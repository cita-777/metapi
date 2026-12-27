import { afterEach, describe, expect, it, vi } from 'vitest';
import { trendSlots, trendTotals } from './keyTrend';

const NOW = Date.parse('2026-01-10T10:30:00.000Z');
const HOUR = 3_600_000;
const bucket = (time: number, totalRequests: number, failedRequests = 0) => ({
  startUtc: new Date(time).toISOString(),
  totalRequests,
  successRequests: totalRequests - failedRequests,
  failedRequests,
  successRate: null,
  totalTokens: totalRequests * 10,
  totalCost: totalRequests * 0.5,
});

describe('密钥用量趋势', () => {
  afterEach(() => vi.unstubAllEnvs());

  it('24 小时固定 24 格，没有调用的时段补成暗灯', () => {
    const slots = trendSlots([bucket(Date.parse('2026-01-10T10:00:00.000Z'), 4)], '24h', NOW);
    expect(slots).toHaveLength(24);
    expect(slots.at(-1)).toMatchObject({ requests: 4, state: 'on', level: 1 });
    expect(slots.slice(0, -1).every((slot) => slot.state === 'off' && slot.requests === 0)).toBe(true);
  });

  it.each([
    ['24h', '2026-01-09T10:00:00Z', 2, '1/9 10:00–12:00'],
    ['7d', '2026-01-03T10:00:00Z', 7, '1/3 10:00–17:00'],
  ] as const)('%s 把窗口前的桶计入首格时，标签和日志起点一起前移', (range, oldest, hours, name) => {
    vi.stubEnv('TZ', 'UTC');
    const start = Date.parse(oldest);
    const end = start + hours * HOUR;
    const slots = trendSlots([bucket(start + HOUR, 2), bucket(start, 1), bucket(end, 4)], range, NOW);
    expect(slots[0]).toMatchObject({ start, end, name, requests: 3 });
    expect(slots[1]).toMatchObject({ start: end, end: end + (hours - 1) * HOUR, requests: 4 });
  });

  it('一半以上失败为红，少量失败为琥珀', () => {
    const last = Date.parse('2026-01-10T10:00:00.000Z');
    const slots = trendSlots([bucket(last - HOUR, 10, 1), bucket(last, 4, 2)], '24h', NOW);
    expect(slots.slice(-2).map((slot) => slot.state)).toEqual(['warn', 'error']);
  });

  it('7 天把 6 个小时合成一格，请求总数不变', () => {
    const last = Date.parse('2026-01-10T10:00:00.000Z');
    const buckets = Array.from({ length: 168 }, (_, index) => bucket(last - index * HOUR, 1));
    const slots = trendSlots(buckets, '7d', NOW);
    expect(slots).toHaveLength(28);
    expect(slots.every((slot) => slot.requests === 6)).toBe(true);
  });

  it('全部从最早一天画到今天，时间很长时合并，不超过 60 格也不丢数量', () => {
    const today = new Date(NOW).setHours(0, 0, 0, 0);
    const day = (ago: number) => {
      const date = new Date(today);
      date.setDate(date.getDate() - ago);
      return date.getTime();
    };
    expect(trendSlots([bucket(day(2), 1), bucket(day(0), 3)], 'all', NOW).map((slot) => slot.requests)).toEqual([1, 0, 3]);
    const long = trendSlots(Array.from({ length: 400 }, (_, index) => bucket(day(index), 1)), 'all', NOW);
    expect(long.length).toBeLessThanOrEqual(60);
    expect(long.reduce((sum, slot) => sum + slot.requests, 0)).toBe(400);
  });

  it.each([
    ['2026-03-08T05:00:00Z', '2026-03-09T04:00:00Z', '2026/3/8'],
    ['2026-11-01T04:00:00Z', '2026-11-02T05:00:00Z', '2026/11/1'],
  ])('全部按纽约本地零点划分夏令时切换日 %s', (from, until, name) => {
    vi.stubEnv('TZ', 'America/New_York');
    const start = Date.parse(from);
    const end = Date.parse(until);
    const slots = trendSlots([bucket(start, 1), bucket(end - 1, 2), bucket(end, 4)], 'all', end + 30 * HOUR);
    expect(slots).toHaveLength(3);
    expect(slots[0]).toMatchObject({ start, end, name, requests: 3 });
    expect(slots[1]).toMatchObject({ start: end, requests: 4 });
  });

  it('跨夏令时合并多天时，标签、桶归属和日志范围使用同一组本地零点', () => {
    vi.stubEnv('TZ', 'America/New_York');
    const start = Date.parse('2026-10-31T04:00:00Z');
    const end = Date.parse('2026-11-02T05:00:00Z');
    const slots = trendSlots([
      bucket(Date.parse('2026-09-04T04:00:00Z'), 1),
      bucket(start, 2),
      bucket(Date.parse('2026-11-01T04:00:00Z'), 3),
      bucket(end, 4),
    ], 'all', Date.parse('2026-11-03T15:00:00Z'));
    expect(slots.at(-2)).toMatchObject({ start, end, name: '2026/10/31–11/1', requests: 5 });
    expect(slots.at(-1)).toMatchObject({ start: end, name: '2026/11/2–11/3', requests: 4 });
  });

  it('时间缺失的记录只计入合计', () => {
    const unknown = { ...bucket(NOW, 2), startUtc: null };
    expect(trendSlots([unknown], '24h', NOW)).toEqual([]);
    expect(trendTotals([unknown])).toMatchObject({ requests: 2, tokens: 20, cost: 1 });
  });
});
