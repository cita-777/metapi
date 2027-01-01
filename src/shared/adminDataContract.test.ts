import { describe, expect, it } from 'vitest';
import {
  announcementQuerySchema, eventQuerySchema, globalSearchQuerySchema, recordIdsSchema,
  usageLogExportSchema, usageLogQuerySchema, usageLogSummarySchema,
} from './adminDataContract.js';
import { siteStatsSchema } from './adminOverviewContract.js';

describe('管理端数据查询契约', () => {
  it('站点趋势只接受按名称索引的统计，特殊名称也要校验金额和次数', () => {
    const accepts = (sites: unknown) => siteStatsSchema.safeParse({
      distribution: [], trend: [{ date: '2026-11-01', sites }],
    }).success;
    const row = { spend: 0.25, calls: 1 };
    for (const invalid of [null, [], [['站点', row]], '站点', new Map()]) expect(accepts(invalid)).toBe(false);
    for (const change of [{ spend: '1' }, { spend: Infinity }, { calls: -1 }, { calls: 0.5 }, { calls: '1' }]) {
      expect(accepts({ ['__proto__']: { ...row, ...change } })).toBe(false);
    }
  });

  it('接受带时差的绝对时间和 IANA 时区，按实际时刻比较上下界', () => {
    const range = { from: '2026-11-01T01:30:00-07:00', to: '2026-11-01T01:30:00-08:00' };
    for (const timezone of ['America/Los_Angeles', 'Asia/Shanghai', '+05:45', '-03:30', 'UTC']) {
      expect(usageLogQuerySchema.parse({ ...range, timezone })).toEqual({ ...range, timezone });
    }
    for (const input of [
      { ...range, from: range.to }, { ...range, to: '2026-11-01T08:00:00Z' },
      { from: '2026-11-01T01:30:00' }, { to: '2026-02-29T00:00:00Z' }, { from: '2026-01-01T01:30:00+24:00' },
      { timezone: 'Not/A_Zone' }, { timezone: '+14:01' }, { timezone: '+02:60' },
    ]) expect(usageLogQuerySchema.safeParse(input).success).toBe(false);
  });

  it('导出区间精确比较毫秒后的数字，末尾补零或换时区不改变边界', () => {
    const from = '2026-01-01T08:00:00.0001+08:00';
    const accepts = (to: string) => usageLogExportSchema.safeParse({ from, to }).success;
    expect(accepts('2026-01-01T00:00:00.000100Z')).toBe(false);
    expect(accepts('2026-01-01T00:00:00.000101Z')).toBe(true);
    expect(accepts('2026-02-01T00:00:00.000100Z')).toBe(true);
    expect(accepts('2026-02-01T00:00:00.000101Z')).toBe(false);
  });

  it('拒绝隐式转换、越界分页、非法过滤和导出参数', () => {
    for (const schema of [usageLogQuerySchema, eventQuerySchema, announcementQuerySchema]) {
      expect(schema.parse({ limit: 100, offset: 0 })).toMatchObject({ limit: 100, offset: 0 });
      for (const invalid of [{ limit: '1' }, { limit: 0 }, { limit: 101 }, { offset: -1 }, { offset: 0.1 },
        { offset: Number.MAX_SAFE_INTEGER + 1 }, { view: 'meta' }]) {
        expect(schema.safeParse(invalid).success).toBe(false);
      }
    }
    for (const schema of [usageLogQuerySchema, usageLogExportSchema]) {
      for (const invalid of [{ maxId: -1 }, { maxId: 2 ** 31 }, { status: 'other' }, { accountId: 1.2 },
        { siteId: 0 }, { downstreamApiKeyId: 2 ** 31 }, { clientFamily: ' ' }, { search: 'a'.repeat(501) },
        { accessType: 'other' }, { terminationReason: 'aborted' }, { export: true }]) {
        expect(schema.safeParse(invalid).success).toBe(false);
      }
    }
    expect(usageLogExportSchema.parse({ maxId: 0, limit: 10_000 })).toEqual({ maxId: 0, limit: 10_000 });
    for (const input of [{ limit: 0 }, { limit: 10_001 }, { offset: 1 },
      { from: '2026-01-01T00:00:00Z', to: '2026-02-01T00:00:01Z' }]) {
      expect(usageLogExportSchema.safeParse(input).success).toBe(false);
    }
  });

  it('批量已读先校验再按输入顺序去重，搜索拒绝无关字段', () => {
    expect(recordIdsSchema.parse({ ids: [9, 2, 9, 4] })).toEqual({ ids: [9, 2, 4] });
    for (const ids of [[], [0], [-1], [1.1], [true], ['1'], [2 ** 53], Array(501).fill(1)]) {
      expect(recordIdsSchema.safeParse({ ids }).success).toBe(false);
    }
    expect(globalSearchQuerySchema.parse({ query: '  match ' })).toEqual({ query: 'match' });
    for (const input of [{ query: 1 }, { query: 'x', limit: 0 }, { query: 'x', limit: 61 }, { query: 'x', id: 1 }]) {
      expect(globalSearchQuerySchema.safeParse(input).success).toBe(false);
    }
  });

  it('未知用量不能伪装成完整的零合计', () => {
    const summary = {
      totalCount: 1, successCount: 1, failedCount: 0, retriedCount: 0, clientAbortCount: 0, unknownAccessCount: 1,
      totalTokens: null, knownTokens: null, tokenSamples: 0, unknownTokenCount: 1,
      estimatedCost: null, knownCostUsd: null, currency: 'USD', costSamples: 0, unknownCostCount: 1,
      averageLatencyMs: null, latencySamples: 0,
    };
    expect(usageLogSummarySchema.parse(summary)).toEqual(summary);
    for (const change of [{ totalTokens: 0 }, { knownCostUsd: 0 }, { estimatedCost: 0 }, { costSamples: 1 }, { currency: 'CNY' }]) {
      expect(usageLogSummarySchema.safeParse({ ...summary, ...change }).success).toBe(false);
    }
  });
});
