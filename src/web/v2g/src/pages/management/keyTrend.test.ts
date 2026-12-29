import { migrateTestDb } from '../../../../../server/test-fixtures/tempDb.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logsPath } from '../proxy-logs/useLogFilters';
import { trendSlots, trendTotals } from './keyTrend';

const NOW = Date.parse('2026-01-10T10:30:00.000Z');
const HOUR = 3_600_000;
const bucket = (time: number, totalRequests: number, failedRequests = 0) => ({
  startUtc: new Date(time).toISOString(),
  totalRequests,
  successRequests: totalRequests - failedRequests,
  failedRequests,
  successRate: null,
  unknownTokensRequests: 0, unknownCostRequests: 0,
  totalTokens: totalRequests * 10,
  totalCost: totalRequests * 0.5,
});

describe('密钥用量趋势', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it('24 小时固定 24 格，没有调用的时段补成暗灯', () => {
    vi.stubEnv('TZ', 'UTC');
    const slots = trendSlots([bucket(Date.parse('2026-01-10T10:00:00.000Z'), 4)], '24h', NOW);
    expect(slots).toHaveLength(24);
    expect(slots.at(-1)).toMatchObject({ requests: 4, state: 'on', level: 1 });
    expect(slots.slice(0, -1).every((slot) => slot.state === 'off' && slot.requests === 0)).toBe(true);
  });

  it.each([
    ['24h', '2026-01-09T10:00:00Z', 2, '1/9 10:00–12:00'],
    ['7d', '2026-01-03T10:00:00Z', 8, '1/3 10:00–18:00'],
  ] as const)('%s 把窗口前的桶计入首格时，标签和日志起点一起前移', (range, oldest, hours, name) => {
    vi.stubEnv('TZ', 'UTC');
    const start = Date.parse(oldest);
    const end = start + hours * HOUR;
    const slots = trendSlots([bucket(start + HOUR, 2), bucket(start, 1), bucket(end, 4)], range, NOW);
    expect(slots[0]).toMatchObject({ start, end, name, requests: 3 });
    expect(slots[1]).toMatchObject({ start: end, end: end + (range === '24h' ? 1 : 6) * HOUR, requests: 4 });
  });

  it.each([
    ['UTC', '2026-01-10T10:00:00Z', '2026-01-10T06:00:00Z'],
    ['Asia/Kolkata', '2026-01-10T04:30:00Z', '2026-01-10T00:30:00Z'],
    ['Asia/Kathmandu', '2026-01-10T04:15:00Z', '2026-01-10T00:15:00Z'],
  ])('%s 的小时柱和六小时柱按本地整点分组，日志范围覆盖整个桶', (zone, hourStart, blockStart) => {
    vi.stubEnv('TZ', zone);
    const start = Date.parse(hourStart);
    const block = Date.parse(blockStart);
    const now = start + HOUR / 2;
    const rows = [bucket(start - HOUR, 2), bucket(start, 3)];
    const day = trendSlots(rows, '24h', now);
    expect(day.at(-2)).toMatchObject({ start: start - HOUR, end: start, requests: 2 });
    expect(day.at(-1)).toMatchObject({ start, end: start + HOUR, name: '1/10 10:00–11:00', requests: 3 });
    const week = trendSlots([bucket(block - HOUR, 1), bucket(block, 4), ...rows], '7d', now);
    expect(week.at(-2)).toMatchObject({ start: block - 6 * HOUR, end: block, requests: 1 });
    expect(week.at(-1)).toMatchObject({ start: block, end: block + 6 * HOUR, name: '1/10 06:00–12:00', requests: 9 });
    expect(week.every((slot) => new Date(slot.start).getMinutes() === 0 && new Date(slot.start).getHours() % 6 === 0)).toBe(true);
  });

  it('纽约回拨后的第二个 01 点仍落在最后一格，两个 01 点各有一小时日志', () => {
    vi.stubEnv('TZ', 'America/New_York');
    const start = Date.parse('2026-11-01T05:00:00Z');
    const slots = trendSlots([bucket(start, 1), bucket(start + HOUR, 2)], '24h', start + 1.5 * HOUR);
    expect(slots.at(-2)).toMatchObject({ start, end: start + HOUR, requests: 1 });
    expect(slots.at(-1)).toMatchObject({ start: start + HOUR, end: start + 2 * HOUR, requests: 2 });
  });

  it('纽约回拨时，服务端返回的两个小时桶点开日志后各自只包含对应的请求', async () => {
    const timeZone = 'America/New_York';
    vi.stubEnv('TZ', timeZone);
    const { db, schema } = await migrateTestDb();
    const { readDownstreamApiKeyTrendBuckets } = await import('../../../../../server/services/downstreamApiKeyTrendService.js');
    const { id } = await db.insert(schema.downstreamApiKeys).values({
      name: 'fall-back', key: 'sk-fall-back',
    }).returning().get();
    const times = ['2026-11-01T05:30:00.000Z', '2026-11-01T06:30:00.000Z'];
    await db.insert(schema.proxyLogs).values(times.map((createdAt, index) => ({
      downstreamApiKeyId: id, createdAt, status: 'success', totalTokens: index + 1,
    }))).run();
    vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-11-01T06:45:00Z'));
    const { buckets } = await readDownstreamApiKeyTrendBuckets({ downstreamApiKeyId: id, range: '24h', timeZone });
    const slots = trendSlots(buckets, '24h').filter((slot) => slot.requests > 0);
    expect(slots).toHaveLength(2);
    slots.forEach((slot, index) => {
      const params = new URL(logsPath({ keyId: id, range: slot }), 'http://localhost').searchParams;
      const from = Date.parse(params.get('from')!);
      const to = Date.parse(params.get('to')!);
      expect(to - from).toBe(HOUR);
      expect(times.filter((time) => from <= Date.parse(time) && Date.parse(time) < to)).toEqual([times[index]]);
      expect(slot).toMatchObject({ requests: 1, tokens: index + 1 });
    });
  });

  it.each([
    ['2026-03-08T05:00:00Z', '2026-03-08T10:00:00Z'],
    ['2026-11-01T04:00:00Z', '2026-11-01T11:00:00Z'],
  ])('7 天跨纽约夏令时，%s 到本地 6 点按实际时长计入同一格', (from, until) => {
    vi.stubEnv('TZ', 'America/New_York');
    const start = Date.parse(from);
    const end = Date.parse(until);
    const slots = trendSlots([bucket(start, 1), bucket(end - HOUR, 2), bucket(end, 4)], '7d', end + HOUR);
    expect(slots.at(-2)).toMatchObject({ start, end, requests: 3 });
    expect(slots.at(-1)).toMatchObject({ start: end, end: end + 6 * HOUR, requests: 4 });
  });

  it('一半以上失败为红，少量失败为琥珀', () => {
    vi.stubEnv('TZ', 'UTC');
    const last = Date.parse('2026-01-10T10:00:00.000Z');
    const slots = trendSlots([bucket(last - HOUR, 10, 1), bucket(last, 4, 2)], '24h', NOW);
    expect(slots.slice(-2).map((slot) => slot.state)).toEqual(['warn', 'error']);
  });

  it('7 天把 6 个小时合成一格，请求总数不变', () => {
    vi.stubEnv('TZ', 'UTC');
    const last = Date.parse('2026-01-10T11:00:00.000Z');
    const buckets = Array.from({ length: 168 }, (_, index) => bucket(last - index * HOUR, 1));
    const slots = trendSlots(buckets, '7d', last + HOUR / 2);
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
