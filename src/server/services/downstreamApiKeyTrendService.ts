/// <reference lib="esnext.temporal" />
import { and, asc, eq, sql, type SQL, type SQLWrapper } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import {
  formatUtcSqlDateTime,
  getResolvedTimeZone,
  parseStoredUtcDateTime,
  type StoredUtcDateTimeInput,
} from './localTimeService.js';

export type DownstreamKeyTrendRange = '24h' | '7d' | 'all';

export type DownstreamKeyTrendBucket = {
  startUtc: string | null;
  totalRequests: number;
  successRequests: number;
  failedRequests: number;
  successRate: number | null;
  totalTokens: number;
  totalCost: number;
  unknownTokensRequests: number;
  unknownCostRequests: number;
};

type DownstreamTrendLogRow = {
  id: number;
  createdAt: StoredUtcDateTimeInput;
  status: string | null;
  totalTokens: number | null;
  totalCost: number | null;
};

type DownstreamTrendBucketAccumulator = {
  startUtc: string;
  totalRequests: number;
  successRequests: number;
  failedRequests: number;
  totalTokens: number;
  totalCost: number;
  unknownTokensRequests: number;
  unknownCostRequests: number;
};

type DownstreamTrendCursor = {
  createdAt: StoredUtcDateTimeInput;
  id: number;
};

const ALL_RANGE_CHUNK_SIZE = 5_000;

export function resolveDownstreamTrendRangeSinceUtc(range: DownstreamKeyTrendRange): string | null {
  const nowTs = Date.now();
  if (range === '24h') return formatUtcSqlDateTime(new Date(nowTs - 24 * 60 * 60 * 1000));
  if (range === '7d') return formatUtcSqlDateTime(new Date(nowTs - 7 * 24 * 60 * 60 * 1000));
  return null;
}

export function resolveDownstreamTrendBucketSeconds(range: DownstreamKeyTrendRange): number {
  return range === 'all' ? 86400 : 3600;
}

export function buildBucketTsExpressionForDialect(
  dialect: 'sqlite' | 'mysql' | 'postgres',
  createdAtColumn: SQLWrapper,
  bucketSeconds: number,
) {
  if (dialect === 'mysql') {
    return sql<number>`floor(unix_timestamp(${createdAtColumn}) / ${bucketSeconds}) * ${bucketSeconds}`;
  }
  if (dialect === 'postgres') {
    const createdAtTimestamp = sql`cast(${createdAtColumn} as timestamp)`;
    if (bucketSeconds === 86400) {
      return sql<number>`extract(epoch from date_trunc('day', ${createdAtTimestamp}))::bigint`;
    }
    return sql<number>`extract(epoch from date_trunc('hour', ${createdAtTimestamp}))::bigint`;
  }
  return sql<number>`cast(cast(strftime('%s', ${createdAtColumn}) as integer) / ${bucketSeconds} as integer) * ${bucketSeconds}`;
}

function resolveBucketTsExpression(bucketSeconds: number) {
  return buildBucketTsExpressionForDialect(runtimeDbDialect, schema.proxyLogs.createdAt, bucketSeconds);
}

function tryTrendZone(timeZone: string) {
  if (!timeZone) return null;
  try {
    // 保留调用方的名称，按 Intl 归一后的标识处理 PST 等时区别名。
    const id = new Intl.DateTimeFormat('en-CA', { timeZone }).resolvedOptions().timeZone;
    return { timeZone, id };
  } catch {
    return null;
  }
}

function resolveTrendZone(raw?: string | null) {
  return tryTrendZone(raw?.trim() ?? '') ?? tryTrendZone(getResolvedTimeZone()) ?? { timeZone: 'UTC', id: 'UTC' };
}

export function resolveDownstreamTrendTimeZone(raw?: string | null): string {
  return resolveTrendZone(raw).timeZone;
}

function createBucketZone(id: string) {
  try {
    new Temporal.ZonedDateTime(0n, id);
    return id;
  } catch {
    // Intl 仍识别 SystemV 等旧时区，Temporal 没有这些规则。按实际日期读取偏移。
    return new Intl.DateTimeFormat('en-US', { timeZone: id, timeZoneName: 'longOffset' });
  }
}

type BucketZone = ReturnType<typeof createBucketZone>;

function zoneAt(zone: BucketZone, epochMs: number): string {
  if (typeof zone === 'string') return zone;
  const name = zone.formatToParts(epochMs).find((part) => part.type === 'timeZoneName');
  return name?.value.replace(/^GMT/, '') || 'UTC';
}

function resolveLocalBucketStartUtc(
  raw: StoredUtcDateTimeInput,
  bucketSeconds: number,
  zone: BucketZone,
): string | null {
  const parsed = parseStoredUtcDateTime(raw);
  if (!parsed) return null;
  const instant = Temporal.Instant.fromEpochMilliseconds(parsed.getTime());
  const local = instant.toZonedDateTimeISO(zoneAt(zone, instant.epochMilliseconds));
  // 跳过午夜时取当天第一个有效时刻，回拨时保留两个同名小时各自的偏移。
  let start = bucketSeconds === 86400
    ? local.startOfDay()
    : local.round({ smallestUnit: 'hour', roundingMode: 'floor' });
  if (bucketSeconds === 86400 && typeof zone !== 'string') {
    // 切换夏令时当天，午夜的偏移可能与请求时不同。
    start = local.toPlainDate().toZonedDateTime(zoneAt(zone, start.epochMilliseconds));
  }
  return start.toInstant().toString({ smallestUnit: 'millisecond' });
}

function accumulateTrendRows(
  accumulator: Map<string, DownstreamTrendBucketAccumulator>,
  rows: DownstreamTrendLogRow[],
  bucketSeconds: number,
  zone: BucketZone,
) {
  for (const row of rows) {
    const startUtc = resolveLocalBucketStartUtc(row.createdAt, bucketSeconds, zone);
    if (!startUtc) continue;
    const bucket = accumulator.get(startUtc) || {
      startUtc,
      totalRequests: 0,
      successRequests: 0,
      failedRequests: 0,
      totalTokens: 0,
      totalCost: 0, unknownTokensRequests: 0, unknownCostRequests: 0,
    };
    const isSuccess = (row.status || '').trim().toLowerCase() === 'success';
    bucket.totalRequests += 1;
    bucket.successRequests += isSuccess ? 1 : 0;
    bucket.failedRequests += isSuccess ? 0 : 1;
    if (row.totalTokens == null) bucket.unknownTokensRequests++;
    if (row.totalCost == null) bucket.unknownCostRequests++;
    bucket.totalTokens += row.totalTokens || 0;
    bucket.totalCost += row.totalCost || 0;
    accumulator.set(startUtc, bucket);
  }
}

function finalizeTrendBuckets(accumulator: Map<string, DownstreamTrendBucketAccumulator>): DownstreamKeyTrendBucket[] {
  return Array.from(accumulator.values())
    .sort((left, right) => left.startUtc.localeCompare(right.startUtc))
    .map((bucket) => ({
      startUtc: bucket.startUtc,
      totalRequests: bucket.totalRequests,
      successRequests: bucket.successRequests,
      failedRequests: bucket.failedRequests,
      successRate: bucket.totalRequests > 0 ? Math.round((bucket.successRequests / bucket.totalRequests) * 1000) / 10 : null,
      totalTokens: bucket.totalTokens,
      unknownTokensRequests: bucket.unknownTokensRequests, unknownCostRequests: bucket.unknownCostRequests,
      totalCost: Math.round(bucket.totalCost * 1_000_000) / 1_000_000,
    }));
}

function buildTrendCursorClause(cursor: DownstreamTrendCursor): SQL {
  return sql`(
    ${schema.proxyLogs.createdAt} > ${cursor.createdAt}
    or (${schema.proxyLogs.createdAt} = ${cursor.createdAt} and ${schema.proxyLogs.id} > ${cursor.id})
  )`;
}

async function readPagedTrendBuckets(
  downstreamApiKeyId: number,
  bucketSeconds: number,
  timeZone: string,
  sinceUtc: string | null,
): Promise<DownstreamKeyTrendBucket[]> {
  const zone = createBucketZone(timeZone);
  const accumulator = new Map<string, DownstreamTrendBucketAccumulator>();
  let cursor: DownstreamTrendCursor | null = null;

  for (;;) {
    const whereClauses: SQL[] = [eq(schema.proxyLogs.downstreamApiKeyId, downstreamApiKeyId)];
    if (sinceUtc) {
      whereClauses.push(sql`${schema.proxyLogs.createdAt} >= ${sinceUtc}`);
    }
    if (cursor) {
      whereClauses.push(buildTrendCursorClause(cursor));
    }

    const rows = await db.select({
      id: schema.proxyLogs.id,
      createdAt: schema.proxyLogs.createdAt,
      status: schema.proxyLogs.status,
      totalTokens: schema.proxyLogs.totalTokens,
      totalCost: schema.proxyLogs.estimatedCost,
    })
      .from(schema.proxyLogs)
      .where(and(...whereClauses))
      .orderBy(asc(schema.proxyLogs.createdAt), asc(schema.proxyLogs.id))
      .limit(ALL_RANGE_CHUNK_SIZE)
      .all();

    if (rows.length <= 0) break;
    accumulateTrendRows(accumulator, rows, bucketSeconds, zone);
    if (rows.length < ALL_RANGE_CHUNK_SIZE) break;
    const lastRow = rows[rows.length - 1];
    cursor = {
      createdAt: lastRow.createdAt,
      id: lastRow.id,
    };
  }

  return finalizeTrendBuckets(accumulator);
}

async function readUtcWindowTrendBuckets(
  downstreamApiKeyId: number,
  bucketSeconds: number,
  sinceUtc: string | null,
): Promise<DownstreamKeyTrendBucket[]> {
  const bucketTs = resolveBucketTsExpression(bucketSeconds);
  const whereClauses: SQL[] = [eq(schema.proxyLogs.downstreamApiKeyId, downstreamApiKeyId)];
  if (sinceUtc) {
    whereClauses.push(sql`${schema.proxyLogs.createdAt} >= ${sinceUtc}`);
  }

  const rows = await db.select({
    bucketTs,
    totalRequests: sql<number>`count(*)`,
    successRequests: sql<number>`coalesce(sum(case when ${schema.proxyLogs.status} = 'success' then 1 else 0 end), 0)`,
    failedRequests: sql<number>`coalesce(sum(case when ${schema.proxyLogs.status} = 'success' then 0 else 1 end), 0)`,
    unknownTokensRequests: sql<number>`count(*) - count(${schema.proxyLogs.totalTokens})`,
    unknownCostRequests: sql<number>`count(*) - count(${schema.proxyLogs.estimatedCost})`,
    totalTokens: sql<number>`coalesce(sum(coalesce(${schema.proxyLogs.totalTokens}, 0)), 0)`,
    totalCost: sql<number>`coalesce(sum(coalesce(${schema.proxyLogs.estimatedCost}, 0)), 0)`,
  })
    .from(schema.proxyLogs)
    .where(and(...whereClauses))
    .groupBy(bucketTs)
    .orderBy(bucketTs)
    .all();

  return rows.map((row) => {
    const tsSeconds = Number(row.bucketTs || 0);
    const totalRequests = Number(row.totalRequests || 0);
    const successRequests = Number(row.successRequests || 0);
    return {
      startUtc: tsSeconds > 0 ? new Date(tsSeconds * 1000).toISOString() : null,
      totalRequests,
      successRequests,
      failedRequests: Number(row.failedRequests || 0),
      successRate: totalRequests > 0 ? Math.round((successRequests / totalRequests) * 1000) / 10 : null,
      unknownTokensRequests: Number(row.unknownTokensRequests), unknownCostRequests: Number(row.unknownCostRequests),
      totalTokens: Number(row.totalTokens || 0),
      totalCost: Math.round(Number(row.totalCost || 0) * 1_000_000) / 1_000_000,
    };
  });
}

export async function readDownstreamApiKeyTrendBuckets(input: {
  downstreamApiKeyId: number;
  range: DownstreamKeyTrendRange;
  timeZone?: string | null;
}): Promise<{
  bucketSeconds: number;
  timeZone: string;
  buckets: DownstreamKeyTrendBucket[];
}> {
  const bucketSeconds = resolveDownstreamTrendBucketSeconds(input.range);
  const sinceUtc = resolveDownstreamTrendRangeSinceUtc(input.range);
  const { timeZone, id: zoneId } = resolveTrendZone(input.timeZone);
  const buckets = input.range !== 'all' && timeZone.toUpperCase() === 'UTC'
    ? await readUtcWindowTrendBuckets(input.downstreamApiKeyId, bucketSeconds, sinceUtc)
    : await readPagedTrendBuckets(input.downstreamApiKeyId, bucketSeconds, zoneId, sinceUtc);

  return {
    bucketSeconds,
    timeZone,
    buckets,
  };
}
