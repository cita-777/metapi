import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { sql } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

type DbModule = typeof import('../db/index.js');
type TrendServiceModule = typeof import('./downstreamApiKeyTrendService.js');

describe('downstreamApiKeyTrendService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let trendService: TrendServiceModule;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    trendService = await import('./downstreamApiKeyTrendService.js');
  });

  beforeEach(async () => {
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.downstreamApiKeys).run();
  });
  afterEach(() => vi.restoreAllMocks());

  it('reads all-range buckets across cursor pages when many rows share the same createdAt', async () => {
    const inserted = await db.insert(schema.downstreamApiKeys).values({
      name: 'cursor-key',
      key: 'sk-cursor-key-001',
      enabled: true,
    }).returning().get();

    const sharedCreatedAt = '2026-04-05T00:15:00.000Z';
    // 保留超过一页的同时间记录，直接在测试库生成，避免逐行构造完整日志。
    await db.run(sql`
      WITH RECURSIVE samples(n) AS (
        SELECT 1 UNION ALL SELECT n + 1 FROM samples WHERE n < 5001
      )
      INSERT INTO ${schema.proxyLogs} (downstream_api_key_id, status, total_tokens, estimated_cost, created_at)
      SELECT ${inserted.id}, 'success', 1, 0.001, ${sharedCreatedAt} FROM samples
    `);

    await db.insert(schema.proxyLogs).values({
      downstreamApiKeyId: inserted.id,
      status: 'failed',
      totalTokens: 2,
      estimatedCost: 0.002,
      createdAt: '2026-04-06T00:30:00.000Z',
    }).run();

    const trend = await trendService.readDownstreamApiKeyTrendBuckets({
      downstreamApiKeyId: inserted.id,
      range: 'all',
      timeZone: 'UTC',
    });

    expect(trend.bucketSeconds).toBe(86400);
    expect(trend.timeZone).toBe('UTC');
    expect(trend.buckets).toHaveLength(2);
    expect(trend.buckets[0]).toMatchObject({
      startUtc: '2026-04-05T00:00:00.000Z',
      totalRequests: 5_001,
      successRequests: 5_001,
      failedRequests: 0,
      totalTokens: 5_001,
    });
    expect(trend.buckets[0]?.totalCost).toBeCloseTo(5.001, 6);
    expect(trend.buckets[1]).toMatchObject({
      startUtc: '2026-04-06T00:00:00.000Z',
      totalRequests: 1,
      successRequests: 0,
      failedRequests: 1,
      totalTokens: 2,
    });
    expect(trend.buckets[1]?.totalCost).toBeCloseTo(0.002, 6);
  });

  it('normalizes trend time zones consistently for explicit and invalid values', () => {
    const fallback = trendService.resolveDownstreamTrendTimeZone();

    expect(trendService.resolveDownstreamTrendTimeZone('UTC')).toBe('UTC');
    expect(trendService.resolveDownstreamTrendTimeZone('Invalid/Zone')).toBe(fallback);
    expect(trendService.resolveDownstreamTrendTimeZone('  ')).toBe(fallback);
  });

  it.each([
    ['America/Santiago', 'all', '2026-09-06T17:30:00Z', '2026-09-06T04:00:00.000Z'],
    ['Australia/Lord_Howe', '24h', '2026-10-03T15:42:00Z', '2026-10-03T15:30:00.000Z'],
    ['PST', 'all', '2026-01-05T04:15:00Z', '2026-01-04T08:00:00.000Z'],
    ['SystemV/EST5EDT', 'all', '2026-04-26T17:30:00Z', '2026-04-26T05:00:00.000Z'],
    ['SystemV/EST5EDT', '24h', '2026-10-25T06:30:00Z', '2026-10-25T06:00:00.000Z'],
  ] as const)('%s 的 %s 趋势从当地日期或小时的第一个有效时刻统计用量', async (timeZone, range, createdAt, startUtc) => {
    vi.spyOn(Date, 'now').mockReturnValue(Date.parse(createdAt) + 60_000);
    const { id } = await db.insert(schema.downstreamApiKeys).values({
      name: 'clock-gap', key: 'sk-clock-gap',
    }).returning().get();
    await db.insert(schema.proxyLogs).values({
      downstreamApiKeyId: id, createdAt, status: 'success', totalTokens: 11, estimatedCost: 0.125,
    }).run();

    const trend = await trendService.readDownstreamApiKeyTrendBuckets({ downstreamApiKeyId: id, range, timeZone });
    expect(trend.timeZone).toBe(timeZone);
    expect(trend.buckets).toMatchObject([
      { startUtc, totalRequests: 1, successRequests: 1, totalTokens: 11, totalCost: 0.125 },
    ]);
  });

  it('纽约回拨的两次 01:30 分属两个整点，但仍属于同一个本地日', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-11-01T07:00:00Z'));
    const { id } = await db.insert(schema.downstreamApiKeys).values({
      name: 'fall-back', key: 'sk-fall-back',
    }).returning().get();
    await db.insert(schema.proxyLogs).values([
      { downstreamApiKeyId: id, createdAt: '2026-11-01T05:30:00Z', status: 'success', totalTokens: 10 },
      { downstreamApiKeyId: id, createdAt: '2026-11-01T06:30:00Z', status: 'failed', totalTokens: 20 },
    ]).run();

    const input = { downstreamApiKeyId: id, timeZone: 'America/New_York' };
    const hourly = await trendService.readDownstreamApiKeyTrendBuckets({ ...input, range: '24h' });
    expect(hourly.buckets).toMatchObject([
      { startUtc: '2026-11-01T05:00:00.000Z', totalRequests: 1, successRequests: 1, totalTokens: 10 },
      { startUtc: '2026-11-01T06:00:00.000Z', totalRequests: 1, failedRequests: 1, totalTokens: 20 },
    ]);
    const daily = await trendService.readDownstreamApiKeyTrendBuckets({ ...input, range: 'all' });
    expect(daily.buckets).toMatchObject([
      { startUtc: '2026-11-01T04:00:00.000Z', totalRequests: 2, totalTokens: 30 },
    ]);
  });

  it.each([
    ['Asia/Kolkata', '2026-11-01T04:30:00.000Z', '2026-11-01T05:30:00.000Z'],
    ['Asia/Kathmandu', '2026-11-01T04:15:00.000Z', '2026-11-01T05:15:00.000Z'],
  ])('%s 按本地整点分桶，去掉请求时间的秒和毫秒', async (timeZone, firstStart, secondStart) => {
    vi.spyOn(Date, 'now').mockReturnValue(Date.parse('2026-11-01T07:00:00Z'));
    const inserted = await db.insert(schema.downstreamApiKeys).values({
      name: 'windowed-local-hour-key',
      key: 'sk-windowed-local-hour-key-001',
      enabled: true,
    }).returning().get();

    await db.insert(schema.proxyLogs).values([
      {
        downstreamApiKeyId: inserted.id,
        status: 'success',
        totalTokens: 10,
        estimatedCost: 0.01,
        createdAt: '2026-11-01T05:10:42.321Z',
      },
      {
        downstreamApiKeyId: inserted.id,
        status: 'failed',
        totalTokens: 20,
        estimatedCost: 0.02,
        createdAt: '2026-11-01T05:40:01.987Z',
      },
    ]).run();

    const trend = await trendService.readDownstreamApiKeyTrendBuckets({
      downstreamApiKeyId: inserted.id,
      range: '24h',
      timeZone,
    });

    expect(trend.bucketSeconds).toBe(3600);
    expect(trend.timeZone).toBe(timeZone);
    expect(trend.buckets).toMatchObject([
      {
        startUtc: firstStart,
        totalRequests: 1,
        successRequests: 1,
        failedRequests: 0,
        totalTokens: 10,
        totalCost: 0.01,
      },
      {
        startUtc: secondStart,
        totalRequests: 1,
        successRequests: 0,
        failedRequests: 1,
        totalTokens: 20,
        totalCost: 0.02,
      },
    ]);
  });
});
