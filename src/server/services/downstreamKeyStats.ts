import { and, eq, inArray, sql } from 'drizzle-orm';
import type { z } from 'zod';
import { keySummaryInput, keyTrendInput } from '../../shared/keyAdminContracts.js';
import { db, hasProxyLogDownstreamApiKeyIdColumn, schema } from '../db/index.js';
import {
  readDownstreamApiKeyTrendBuckets, resolveDownstreamTrendBucketSeconds,
  resolveDownstreamTrendRangeSinceUtc, resolveDownstreamTrendTimeZone,
} from './downstreamApiKeyTrendService.js';
import { KeyAdminError, readKeyData } from './keyAdminAccess.js';

// 列表和筛选归界面所有。汇总只按 ID 关联读数，不再复制一套可能包含凭据的密钥详情。
export function summarizeDownstreamKeys({ range }: z.infer<typeof keySummaryInput>) {
  return readKeyData(async () => {
    const keys: { id: number }[] = await db.select({ id: schema.downstreamApiKeys.id }).from(schema.downstreamApiKeys).all();
    if (!keys.length) return { range, items: [] };
    const columnReady = await hasProxyLogDownstreamApiKeyIdColumn();
    const sinceUtc = resolveDownstreamTrendRangeSinceUtc(range);
    const ids = keys.map((k) => k.id);

    const usageRows = columnReady
      ? await db.select({
        keyId: schema.proxyLogs.downstreamApiKeyId,
        totalRequests: sql<number>`count(*)`,
        successRequests: sql<number>`coalesce(sum(case when ${schema.proxyLogs.status} = 'success' then 1 else 0 end), 0)`,
        failedRequests: sql<number>`coalesce(sum(case when ${schema.proxyLogs.status} = 'success' then 0 else 1 end), 0)`,
        totalTokens: sql<number>`coalesce(sum(${schema.proxyLogs.totalTokens}), 0)`,
        totalCost: sql<number>`coalesce(sum(${schema.proxyLogs.estimatedCost}), 0)`,
        unknownTokensRequests: sql<number>`count(*) - count(${schema.proxyLogs.totalTokens})`,
        unknownCostRequests: sql<number>`count(*) - count(${schema.proxyLogs.estimatedCost})`,
      })
        .from(schema.proxyLogs)
        .where(and(
          inArray(schema.proxyLogs.downstreamApiKeyId, ids),
          ...(sinceUtc ? [sql`${schema.proxyLogs.createdAt} >= ${sinceUtc}`] : []),
        ))
        .groupBy(schema.proxyLogs.downstreamApiKeyId)
        .all()
      : [];

    const usageByKey = new Map<number, {
      totalRequests: number;
      successRequests: number;
      failedRequests: number;
      totalTokens: number;
      totalCost: number;
      unknownTokensRequests: number;
      unknownCostRequests: number;
    }>();

    for (const row of usageRows) {
      const keyId = Number(row.keyId ?? 0);
      if (!Number.isFinite(keyId) || keyId <= 0) continue;
      usageByKey.set(keyId, {
        totalRequests: Number(row.totalRequests || 0),
        successRequests: Number(row.successRequests || 0),
        failedRequests: Number(row.failedRequests || 0),
        totalTokens: Number(row.totalTokens || 0),
        totalCost: Number(row.totalCost || 0),
        unknownTokensRequests: Number(row.unknownTokensRequests),
        unknownCostRequests: Number(row.unknownCostRequests),
      });
    }

    return {
      range,
      items: keys.map((key) => {
        const usage = usageByKey.get(key.id) || {
          totalRequests: 0,
          successRequests: 0,
          failedRequests: 0,
          totalTokens: 0,
          totalCost: 0,
          unknownTokensRequests: 0,
          unknownCostRequests: 0,
        };
        const successRate = usage.totalRequests > 0
          ? Math.round((usage.successRequests / usage.totalRequests) * 1000) / 10
          : null;
        return {
          id: key.id,
          rangeUsage: {
            usageUnavailable: !columnReady,
            unknownTokensRequests: usage.unknownTokensRequests,
            unknownCostRequests: usage.unknownCostRequests,
            totalRequests: usage.totalRequests,
            successRequests: usage.successRequests,
            failedRequests: usage.failedRequests,
            successRate,
            totalTokens: usage.totalTokens,
            totalCost: Math.round(usage.totalCost * 1_000_000) / 1_000_000,
          },
        };
      }),
    };
  });
}

export function downstreamKeyTrend({ id, range, timeZone }: z.infer<typeof keyTrendInput>) {
  return readKeyData(async () => {
    const row = await db.select({ id: schema.downstreamApiKeys.id }).from(schema.downstreamApiKeys)
      .where(eq(schema.downstreamApiKeys.id, id)).get();
    if (!row) throw new KeyAdminError('not_found');
    const usageUnavailable = !await hasProxyLogDownstreamApiKeyIdColumn();
    const trend = usageUnavailable ? {
      bucketSeconds: resolveDownstreamTrendBucketSeconds(range), timeZone: resolveDownstreamTrendTimeZone(timeZone), buckets: [],
    } : await readDownstreamApiKeyTrendBuckets({ downstreamApiKeyId: id, range, timeZone });
    return { id, range, usageUnavailable, ...trend };
  });
}
