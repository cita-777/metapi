import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getTableColumns, getTableName, type SQL } from 'drizzle-orm';
import { MySqlDialect } from 'drizzle-orm/mysql-core';
import { integer, real, sqliteTable, text } from 'drizzle-orm/sqlite-core';

const analyticsProjectionCheckpoints = sqliteTable('analytics_projection_checkpoints', {
  projectorKey: text('projector_key').primaryKey(),
  timeZone: text('time_zone'),
  lastProxyLogId: integer('last_proxy_log_id'),
  watermarkCreatedAt: text('watermark_created_at'),
  recomputeFromId: integer('recompute_from_id'),
  recomputeRequestedAt: text('recompute_requested_at'),
  recomputeReason: text('recompute_reason'),
  recomputeStartedAt: text('recompute_started_at'),
  recomputeCompletedAt: text('recompute_completed_at'),
  leaseOwner: text('lease_owner'),
  leaseToken: text('lease_token'),
  leaseExpiresAt: text('lease_expires_at'),
  lastProjectedAt: text('last_projected_at'),
  lastSuccessfulAt: text('last_successful_at'),
  lastError: text('last_error'),
  createdAt: text('created_at'),
  updatedAt: text('updated_at'),
});

const proxyLogs = sqliteTable('proxy_logs', {
  id: integer('id').primaryKey(),
  accountId: integer('account_id'),
  createdAt: text('created_at'),
  status: text('status'),
  latencyMs: integer('latency_ms'),
  totalTokens: integer('total_tokens'),
  estimatedCost: real('estimated_cost'),
  modelActual: text('model_actual'),
  modelRequested: text('model_requested'),
});

const accounts = sqliteTable('accounts', {
  id: integer('id').primaryKey(),
  siteId: integer('site_id'),
});

const sites = sqliteTable('sites', {
  id: integer('id').primaryKey(),
  platform: text('platform'),
});

const siteDayUsage = sqliteTable('site_day_usage', {
  localDay: text('local_day'),
  siteId: integer('site_id'),
  totalCalls: integer('total_calls'),
  successCalls: integer('success_calls'),
  failedCalls: integer('failed_calls'),
  totalTokens: integer('total_tokens'),
  totalSummarySpend: real('total_summary_spend'),
  totalSiteSpend: real('total_site_spend'),
  totalLatencyMs: integer('total_latency_ms'),
  latencyCount: integer('latency_count'),
  updatedAt: text('updated_at'),
});

const siteHourUsage = sqliteTable('site_hour_usage', {
  bucketStartUtc: text('bucket_start_utc'),
  siteId: integer('site_id'),
  totalCalls: integer('total_calls'),
  successCalls: integer('success_calls'),
  failedCalls: integer('failed_calls'),
  totalTokens: integer('total_tokens'),
  totalSummarySpend: real('total_summary_spend'),
  totalSiteSpend: real('total_site_spend'),
  totalLatencyMs: integer('total_latency_ms'),
  latencyCount: integer('latency_count'),
  updatedAt: text('updated_at'),
});

const modelDayUsage = sqliteTable('model_day_usage', {
  localDay: text('local_day'),
  siteId: integer('site_id'),
  model: text('model'),
  totalCalls: integer('total_calls'),
  successCalls: integer('success_calls'),
  failedCalls: integer('failed_calls'),
  totalTokens: integer('total_tokens'),
  totalSpend: real('total_spend'),
  totalLatencyMs: integer('total_latency_ms'),
  latencyCount: integer('latency_count'),
  updatedAt: text('updated_at'),
});

const schema = {
  analyticsProjectionCheckpoints,
  proxyLogs,
  accounts,
  sites,
  siteDayUsage,
  siteHourUsage,
  modelDayUsage,
};

type MockState = {
  checkpoint: Record<string, unknown> | null;
  proxyRows: Array<Record<string, unknown>>;
  siteDayRows: Array<Record<string, unknown>>;
  siteHourRows: Array<Record<string, unknown>>;
  modelDayRows: Array<Record<string, unknown>>;
  onDuplicateKeyUpdateTables: string[];
};

const state: MockState = {
  checkpoint: null,
  proxyRows: [],
  siteDayRows: [],
  siteHourRows: [],
  modelDayRows: [],
  onDuplicateKeyUpdateTables: [],
};

function resetMockState() {
  state.checkpoint = null;
  state.proxyRows = [];
  state.siteDayRows = [];
  state.siteHourRows = [];
  state.modelDayRows = [];
  state.onDuplicateKeyUpdateTables = [];
}

function resolveTableName(table: unknown): string {
  if (table === analyticsProjectionCheckpoints) return 'analytics_projection_checkpoints';
  if (table === proxyLogs) return 'proxy_logs';
  if (table === siteDayUsage) return 'site_day_usage';
  if (table === siteHourUsage) return 'site_hour_usage';
  if (table === modelDayUsage) return 'model_day_usage';
  return 'unknown';
}

function applyInsert(
  table: unknown,
  values: Record<string, unknown> | Array<Record<string, unknown>>,
  onDuplicateSet: Record<string, unknown> | null,
) {
  if (table === analyticsProjectionCheckpoints) {
    if (!state.checkpoint) {
      state.checkpoint = { ...(values as Record<string, unknown>) };
      return;
    }
    if (onDuplicateSet) {
      state.checkpoint = { ...state.checkpoint, ...onDuplicateSet };
    }
    return;
  }

  if (table === siteDayUsage) {
    state.siteDayRows.push({ ...(values as Record<string, unknown>) });
    return;
  }

  if (table === siteHourUsage) {
    state.siteHourRows.push({ ...(values as Record<string, unknown>) });
    return;
  }

  if (table === modelDayUsage) {
    state.modelDayRows.push({ ...(values as Record<string, unknown>) });
  }
}

const duplicateUpdate = vi.fn();
const lockCheckpoint = vi.fn();

function makeInsertChain(table: unknown) {
  let values: Record<string, unknown> | Array<Record<string, unknown>> = {};
  let onDuplicateSet: Record<string, unknown> | null = null;

  const chain = {
    values(nextValues: Record<string, unknown> | Array<Record<string, unknown>>) {
      values = nextValues;
      return chain;
    },
    onDuplicateKeyUpdate(input: { set: Record<string, unknown> }) {
      state.onDuplicateKeyUpdateTables.push(resolveTableName(table));
      duplicateUpdate(table, input.set);
      onDuplicateSet = input.set;
      return chain;
    },
    run: vi.fn(async () => {
      applyInsert(table, values, onDuplicateSet);
      return { changes: 1 };
    }),
  };

  return chain;
}

function makeSelectChain() {
  let fromTable: unknown = null;

  const chain = {
    from(table: unknown) {
      fromTable = table;
      return chain;
    },
    leftJoin() {
      return chain;
    },
    where() {
      return chain;
    },
    orderBy() {
      return chain;
    },
    limit() {
      return chain;
    },
    for(mode: string) {
      lockCheckpoint(fromTable, mode);
      return chain;
    },
    async get() {
      if (fromTable === analyticsProjectionCheckpoints) {
        return state.checkpoint ? { ...state.checkpoint } : undefined;
      }
      if (fromTable === proxyLogs) {
        return state.proxyRows[0] ? { ...state.proxyRows[0] } : undefined;
      }
      return undefined;
    },
    async all() {
      if (fromTable === proxyLogs) {
        return state.proxyRows.map((row) => ({ ...row }));
      }
      if (fromTable === siteDayUsage) {
        return state.siteDayRows.map((row) => ({ ...row }));
      }
      if (fromTable === siteHourUsage) {
        return state.siteHourRows.map((row) => ({ ...row }));
      }
      if (fromTable === modelDayUsage) {
        return state.modelDayRows.map((row) => ({ ...row }));
      }
      return [];
    },
  };

  return chain;
}

function makeUpdateChain(table: unknown) {
  let setValues: Record<string, unknown> = {};

  const chain = {
    set(nextValues: Record<string, unknown>) {
      setValues = nextValues;
      return chain;
    },
    where() {
      return chain;
    },
    run: vi.fn(async () => {
      if (table === analyticsProjectionCheckpoints && state.checkpoint) {
        // 同一毫秒申请、续期时，MySQL 可能报告零行变更。
        if (setValues.leaseExpiresAt && setValues.leaseExpiresAt === state.checkpoint.leaseExpiresAt) {
          return { changes: 0 };
        }
        state.checkpoint = { ...state.checkpoint, ...setValues };
        return { changes: 1 };
      }
      return { changes: 0 };
    }),
  };

  return chain;
}

const db = {
  insert: vi.fn((table: unknown) => makeInsertChain(table)),
  select: vi.fn(() => makeSelectChain()),
  update: vi.fn((table: unknown) => makeUpdateChain(table)),
  transaction: vi.fn(async (callback: (tx: typeof db) => Promise<unknown>) => callback(db)),
};

vi.mock('../db/index.js', () => ({
  db,
  runtimeDbDialect: 'mysql',
  schema,
}));

vi.mock('./modelPricingService.js', () => ({
  fallbackTokenCost: vi.fn(() => 0),
}));

vi.mock('./localTimeService.js', () => ({
  getLocalRangeStartDayKey: vi.fn(() => '2026-04-08'),
  getResolvedTimeZone: vi.fn(() => 'Local'),
  toLocalDayKeyFromStoredUtc: vi.fn(() => '2026-04-08'),
  toLocalDayStartUtcFromStoredUtc: vi.fn(() => '2026-04-08 00:00:00'),
  toLocalHourStartUtcFromStoredUtc: vi.fn(() => '2026-04-08 02:00:00'),
}));

vi.mock('./snapshotCacheService.js', () => ({
  clearSnapshotCache: vi.fn(),
}));

vi.mock('./insightDayProjection.js', () => ({
  projectInsightDaysUnderUsageLease: vi.fn(async () => 1),
  resetInsightProjectionFromDay: vi.fn(async () => undefined),
}));

type UsageAggregationModule = typeof import('./usageAggregationService.js');

describe('usageAggregationService mysql conflict handling', () => {
  let usageAggregationModule: UsageAggregationModule;

  beforeEach(async () => {
    resetMockState();
    duplicateUpdate.mockClear();
    lockCheckpoint.mockClear();
    vi.resetModules();
    usageAggregationModule = await import('./usageAggregationService.js');
    await usageAggregationModule.__resetUsageAggregationProjectorForTests();
  });

  it('uses mysql duplicate-key upserts for checkpoint creation and aggregate writes', async () => {
    state.proxyRows = [{
      id: 1,
      createdAt: '2026-04-08 02:10:00',
      status: 'success',
      latencyMs: 120,
      totalTokens: 100,
      estimatedCost: 0.2,
      modelActual: 'gpt-5',
      modelRequested: 'gpt-5',
      siteId: 7,
      sitePlatform: 'new-api',
    }];

    const result = await usageAggregationModule.runUsageAggregationProjectionPass();
    expect((await import('./insightDayProjection.js')).projectInsightDaysUnderUsageLease).toHaveBeenCalled();

    expect(result).toEqual({
      processedLogs: 1,
      watermarkId: 1,
      recomputed: false,
    });
    expect(state.onDuplicateKeyUpdateTables).toEqual([
      'analytics_projection_checkpoints',
      'site_day_usage',
      'site_hour_usage',
      'model_day_usage',
    ]);
    expect(state.siteDayRows).toEqual([
      expect.objectContaining({
        localDay: '2026-04-08',
        siteId: 7,
        totalCalls: 1,
        successCalls: 1,
        failedCalls: 0,
        totalTokens: 100,
      }),
    ]);
    expect(state.siteHourRows).toEqual([
      expect.objectContaining({
        bucketStartUtc: '2026-04-08 02:00:00',
        siteId: 7,
        totalCalls: 1,
      }),
    ]);
    expect(state.modelDayRows).toEqual([
      expect.objectContaining({
        localDay: '2026-04-08',
        siteId: 7,
        model: 'gpt-5',
        totalCalls: 1,
      }),
    ]);
    expect(state.checkpoint).toEqual(expect.objectContaining({
      projectorKey: 'usage-aggregates-v1',
      lastProxyLogId: 1,
      leaseOwner: null,
      leaseToken: null,
      leaseExpiresAt: null,
      lastError: null,
    }));
  });

  it('MySQL 同值续期返回零行时加锁核实令牌，仍可提交用量', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      state.proxyRows = [{ id: 1, siteId: 7, createdAt: '2026-04-08 02:10:00', status: 'success' }];
      expect(await usageAggregationModule.runUsageAggregationProjectionPass()).toMatchObject({ processedLogs: 1 });
      expect(lockCheckpoint).toHaveBeenCalledWith(analyticsProjectionCheckpoints, 'update');
      expect(state.checkpoint).toMatchObject({ lastProxyLogId: 1, leaseToken: null });
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    { table: siteDayUsage, spend: { totalSummarySpend: 0.0002, totalSiteSpend: 0 } },
    { table: siteHourUsage, spend: { totalSummarySpend: 0.0002, totalSiteSpend: 0 } },
    { table: modelDayUsage, spend: { totalSpend: 0.0002 } },
  ])("MySQL 冲突时只给原行的指标列加上本批增量", async ({ table, spend }) => {
    state.proxyRows = [{
      id: 1, createdAt: '2026-04-08 02:10:00', status: 'failed', latencyMs: 42, totalTokens: 100,
      estimatedCost: null, modelActual: 'model', siteId: 7, sitePlatform: 'new-api',
    }];
    await usageAggregationModule.runUsageAggregationProjectionPass();
    const [, set] = duplicateUpdate.mock.calls.find(([target]) => target === table)!;
    const deltas = { totalCalls: 1, successCalls: 0, failedCalls: 1, totalTokens: 100, totalLatencyMs: 42, latencyCount: 1, ...spend };
    expect(Object.keys(set).sort()).toEqual([...Object.keys(deltas), 'updatedAt'].sort());
    expect(set.updatedAt).toEqual(expect.any(String));
    const dialect = new MySqlDialect();
    const columns = getTableColumns(table);
    for (const [field, delta] of Object.entries(deltas)) {
      const column = columns[field as keyof typeof columns];
      const { sql, params } = dialect.sqlToQuery(set[field] as SQL);
      const name = `\`${getTableName(table)}\`.\`${column.name}\``;
      if (field === 'totalTokens' || field === 'totalLatencyMs') {
        expect(sql).toBe(`case when ${name} between ? and ? then ${name} + ? end`);
        expect(params).toEqual([Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER - delta, delta]);
      } else {
        expect(sql).toBe(`${name} + ?`);
        expect(params).toEqual([delta]);
      }
    }
  });

});
