import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq, sql } from 'drizzle-orm';
import { afterAll, assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRuntimeSchemaClient } from '../db/runtimeSchemaBootstrap.js';
import { serializeHistoricalSite } from './proxySourceSnapshot.js';

type Database = typeof import('../db/index.js');
let database: Database;
let db: Database['db'];
let s: Database['schema'];
let projector: typeof import('./usageAggregationService.js');
let cleanup: typeof import('./retiredUpstreamCleanup.js')['removeRetiredUpstreams'];
const beforeWrite = vi.fn();
const beforeCommit = vi.fn();

beforeAll(async () => {
  database = await migrateTestDb();
  ({ db, schema: s } = database);
  ({ removeRetiredUpstreams: cleanup } = await import('./retiredUpstreamCleanup.js'));

  // 两个实例共享测试库，各自保留进程内的投影队列。只在旧实例读完、开启真实事务前让出执行权。
  vi.resetModules();
  vi.doMock('../db/index.js', () => ({
    ...database,
    get runtimeDbDialect() { return database.runtimeDbDialect; },
    db: new Proxy(db, {
      get(target, key) {
        if (key !== 'transaction') return Reflect.get(target, key);
        return async (operation: (tx: typeof db) => Promise<unknown>) => {
          await beforeWrite();
          return target.transaction(async (tx: typeof db) => {
            const result = await operation(tx);
            await beforeCommit(tx);
            return result;
          });
        };
      },
    }),
  }));
  projector = await import('./usageAggregationService.js');
});

afterAll(() => { vi.doUnmock('../db/index.js'); });

const usage = 'usage-aggregates-v1';
const insight = 'routing-insights-v1';
const expired = '2000-01-01T00:00:00.000Z';
const successor = {
  leaseOwner: 'other', leaseToken: 'other-token', leaseExpiresAt: '2099-01-01T00:00:00.000Z', lastError: 'other-error',
};

async function setUsage(values: Partial<typeof s.analyticsProjectionCheckpoints.$inferInsert>) {
  await db.update(s.analyticsProjectionCheckpoints).set(values)
    .where(eq(s.analyticsProjectionCheckpoints.projectorKey, usage)).run();
}

async function snapshot() {
  const checkpoints = s.analyticsProjectionCheckpoints;
  return {
    checkpoints: await db.select().from(checkpoints).orderBy(checkpoints.projectorKey).all(),
    days: await db.select().from(s.siteDayUsage).all(),
    hours: await db.select().from(s.siteHourUsage).all(),
    models: await db.select().from(s.modelDayUsage).all(),
    insights: await db.select().from(s.insightDayUsage).all(),
    logs: await db.select().from(s.proxyLogs).all(),
  };
}

for (const [dialect, connectionString] of [
  ['sqlite', ''],
  ['mysql', process.env.DB_PARITY_MYSQL_URL ?? ''],
  ['postgres', process.env.DB_PARITY_POSTGRES_URL ?? ''],
] as const) {
  if (dialect !== 'sqlite' && !connectionString) continue;
  describe(`${dialect} 统计投影租约`, () => {
    beforeAll(async () => {
      if (dialect !== 'sqlite') await database.switchRuntimeDatabase(dialect, connectionString, false);
    });

    beforeEach(async () => {
      beforeWrite.mockReset();
      beforeCommit.mockReset();
      for (const table of [s.analyticsProjectionCheckpoints, s.settings, s.proxyLogs, s.insightDayUsage, s.resourceIdentityOperations, s.sites]) {
        await db.delete(table).run();
      }
      await db.insert(s.sites).values([
        { id: 1, name: 'retired', platform: 'one-api', url: 'https://retired.example.test' },
        { id: 2, name: 'kept', platform: 'new-api', url: 'https://kept.example.test' },
      ]).run();
      await db.insert(s.accounts).values({ id: 1, siteId: 1, accessToken: 'fixture' }).run();
      await db.insert(s.proxyLogs).values({
        id: 1, accountId: 1, modelActual: 'video', createdAt: '2026-01-01 00:00:00',
        status: 'success', totalTokens: 10, sourceSnapshot: serializeHistoricalSite(1, 'one-api'),
      }).run();
      await db.insert(s.analyticsProjectionCheckpoints).values([{ projectorKey: usage }, { projectorKey: insight }]).run();
    });

    it('两轮投影跨过 32 位上限，明细、汇总、洞察与 SQL 聚合都返回数值', async () => {
      const metrics = { totalTokens: 2_000_000_000, promptTokens: 1_200_000_000, completionTokens: 800_000_000, latencyMs: 1_100_000_000 };
      await db.update(s.proxyLogs).set(metrics).run();
      await projector.runUsageAggregationProjectionPass();
      const { logs } = await snapshot();
      await db.insert(s.proxyLogs).values({ ...logs[0], id: 2 }).run();
      await projector.runUsageAggregationProjectionPass();
      const result = await snapshot();
      for (const rows of [result.days, result.hours, result.models]) {
        expect(rows).toMatchObject([{ totalCalls: 2, totalTokens: 4_000_000_000, totalLatencyMs: 2_200_000_000 }]);
      }
      expect(result.insights).toMatchObject([{
        promptTokens: 2_400_000_000, completionTokens: 1_600_000_000, totalTokens: 4_000_000_000, latencySum: 2_200_000_000,
      }]);
      expect(await db.select({
        tokens: sql<number>`sum(${s.siteDayUsage.totalTokens})`, count: sql<number>`count(*)`,
      }).from(s.siteDayUsage).get()).toEqual({ tokens: 4_000_000_000, count: 1 });
      await db.update(s.proxyLogs).set({ totalTokens: 4_000_000_000 }).run();
      expect((await snapshot()).logs[0].totalTokens).toBe(4_000_000_000);
    });

    it('明细写入和 SUM 均拒绝不安全整数，洞察越界时只撤销洞察批次', async () => {
      const writeUnsafe = async () => db.update(s.proxyLogs).set({ totalTokens: Number.MAX_SAFE_INTEGER + 1 }).run();
      await expect(writeUnsafe()).rejects.toThrow(/安全整数/);
      await projector.runUsageAggregationProjectionPass();
      await db.update(s.insightDayUsage).set({ totalTokens: Number.MAX_SAFE_INTEGER }).run();
      const { logs } = await snapshot();
      await db.insert(s.proxyLogs).values({ ...logs[0], id: 2 }).run();
      await expect(projector.runUsageAggregationProjectionPass()).rejects.toThrow();
      const result = await snapshot();
      expect(result.insights[0].totalTokens).toBe(Number.MAX_SAFE_INTEGER);
      expect(result.checkpoints).toMatchObject([
        { projectorKey: insight, lastProxyLogId: 1 }, { projectorKey: usage, lastProxyLogId: 2 },
      ]);
      await db.update(s.insightDayUsage).set({ totalTokens: 10 }).run();
      await projector.runUsageAggregationProjectionPass();
      expect((await snapshot()).insights[0].totalTokens).toBe(20);
      expect((await snapshot()).days[0].totalTokens).toBe(20);
      await db.update(s.proxyLogs).set({ totalTokens: Number.MAX_SAFE_INTEGER }).run();
      await expect(db.select({ tokens: sql<number>`sum(${s.proxyLogs.totalTokens})` }).from(s.proxyLogs).get()).rejects.toThrow();
    });

    it('累计超过 JS 安全范围时整批回滚，原进度和原始日志都保留', async () => {
      await projector.runUsageAggregationProjectionPass();
      await db.update(s.modelDayUsage).set({ totalTokens: Number.MAX_SAFE_INTEGER }).run();
      const { logs } = await snapshot();
      await db.insert(s.proxyLogs).values({ ...logs[0], id: 2 }).run();
      await expect(projector.runUsageAggregationProjectionPass()).rejects.toThrow();
      const result = await snapshot();
      expect(result.logs).toHaveLength(2);
      expect(result.days[0].totalTokens).toBe(10);
      expect(result.hours[0].totalTokens).toBe(10);
      expect(result.models[0].totalTokens).toBe(Number.MAX_SAFE_INTEGER);
      expect(result.checkpoints.map((row) => row.lastProxyLogId)).toEqual([1, 1]);
    });

    if (dialect === 'sqlite') {
      it('调度失败不产生未处理的拒绝，重复失败限频，下一轮从原进度恢复，直接调用保留原错误', async () => {
        const failure = new Error('Failed query: INSERT INTO private_table\nparams: hidden-data');
        beforeCommit.mockRejectedValue(failure);
        await expect(projector.runUsageAggregationProjectionPass()).rejects.toBe(failure);
        const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
        vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
        try {
          projector.startUsageAggregationProjectorScheduler();
          await vi.waitFor(() => expect(warning).toHaveBeenCalledTimes(1));
          await vi.advanceTimersByTimeAsync(5_000);
          await vi.waitFor(() => expect(beforeCommit).toHaveBeenCalledTimes(3));
          const failed = await snapshot();
          expect(failed.days).toHaveLength(0);
          expect(failed.checkpoints.map((row) => row.lastProxyLogId)).toEqual([0, 0]);
          expect(JSON.stringify([warning.mock.calls, failed.checkpoints])).not.toMatch(/private_table|hidden-data/);
          expect(warning).toHaveBeenCalledTimes(1);
          beforeCommit.mockReset();
          await vi.advanceTimersByTimeAsync(5_000);
          await vi.waitFor(async () => expect((await snapshot()).insights).toMatchObject([{ totalTokens: 10 }]));
          expect((await snapshot()).days).toMatchObject([{ totalCalls: 1, totalTokens: 10 }]);
        } finally {
          await projector.stopUsageAggregationProjectorScheduler();
          vi.useRealTimers();
          warning.mockRestore();
        }
      });
    }

    it.each(['用量批次', '有明细重算', '无明细重算', '洞察批次', '首次创建洞察检查点'])('%s 写入前失租，清理后不回写且只返回已提交进度', async (stage) => {
      if (stage === '用量批次') {
        // 旧批次读到了重绑后的保留站点。即使退出站点已删除，外键也无法阻止误记。
        await db.update(s.accounts).set({ siteId: 2, identityRevision: 2, createdAt: '2025-12-01 00:00:00' }).run();
        await db.update(s.proxyLogs).set({ sourceSnapshot: null }).run();
        await db.insert(s.resourceIdentityOperations).values({
          operationKey: 'move', resourceType: 'account', resourceId: 1, expectedRevision: 1,
          beforeIdentity: '{"siteId":1}', afterIdentity: '{"siteId":2}', createdAt: '2026-02-01 00:00:00', result: '{}',
        }).run();
      }
      if (stage === '洞察批次') beforeWrite.mockImplementationOnce(() => undefined);
      if (stage === '首次创建洞察检查点') {
        await setUsage({ lastProxyLogId: 1 });
        await db.delete(s.proxyLogs).run();
        await db.delete(s.analyticsProjectionCheckpoints).where(eq(s.analyticsProjectionCheckpoints.projectorKey, insight)).run();
      }
      if (stage.endsWith('重算')) {
        await setUsage({ lastProxyLogId: 1, recomputeFromId: stage === '有明细重算' ? 1 : 2 });
        await db.insert(s.siteDayUsage).values({ localDay: '2026-01-03', siteId: 2, totalCalls: 1, successCalls: 1 }).run();
        await db.insert(s.insightDayUsage).values({ localDay: '2026-01-03', model: 'kept', successCount: 1 }).run();
      }
      let cleaned: Awaited<ReturnType<typeof snapshot>> | undefined;
      beforeWrite.mockImplementationOnce(async () => {
        await setUsage({ leaseExpiresAt: expired });
        await cleanup();
        await setUsage(successor);
        cleaned = await snapshot();
        expect(cleaned.logs).toEqual([]);
        expect(cleaned.checkpoints).toHaveLength(stage === '首次创建洞察检查点' ? 1 : 2);
        expect(cleaned.days).toHaveLength(stage.endsWith('重算') ? 1 : 0);
        expect(cleaned.insights).toHaveLength(stage.endsWith('重算') ? 1 : 0);
      });
      const result = await projector.runUsageAggregationProjectionPass();
      expect(cleaned).toBeDefined();
      expect(await snapshot()).toEqual(cleaned);
      expect(result).toEqual({
        processedLogs: stage === '洞察批次' ? 1 : 0, watermarkId: stage === '用量批次' ? 0 : 1, recomputed: false,
      });
    });

    it('租约过期但未换持有者时，用量和洞察写入均在事务内续期', async () => {
      await db.delete(s.analyticsProjectionCheckpoints).where(eq(s.analyticsProjectionCheckpoints.projectorKey, insight)).run();
      beforeWrite.mockImplementation(() => setUsage({ leaseExpiresAt: expired }));
      beforeCommit.mockImplementation(async (tx: typeof db) => {
        const row = await tx.select().from(s.analyticsProjectionCheckpoints)
          .where(eq(s.analyticsProjectionCheckpoints.projectorKey, usage)).get();
        assert(typeof row?.leaseExpiresAt === 'string');
        expect(Date.parse(row.leaseExpiresAt)).toBeGreaterThan(Date.now());
      });
      expect(await projector.runUsageAggregationProjectionPass()).toMatchObject({ processedLogs: 1, watermarkId: 1 });
      expect(beforeCommit).toHaveBeenCalledTimes(3);
      expect((await snapshot()).insights).toMatchObject([{ totalTokens: 10 }]);
    });

    it.each(['退出上游', '恢复出厂', '清空用量', '保留期清理'])('%s 取得租约后被接管，拒绝删除并提示重试', async (action) => {
      const logs = await import('./logCleanupService.js');
      await db.update(s.analyticsProjectionCheckpoints).set({ lastProxyLogId: 1 }).run();
      let owned: Awaited<ReturnType<typeof snapshot>> | undefined;
      beforeWrite.mockImplementationOnce(async () => {
        await setUsage(successor);
        owned = await snapshot();
      });
      const run = async () => {
        if (action === '退出上游') return (await import('./retiredUpstreamCleanup.js')).removeRetiredUpstreams();
        if (action === '恢复出厂') return (await import('./factoryResetService.js')).performFactoryReset({
          switchRuntimeDatabase: async () => { throw new Error('不应切换数据库'); },
        });
        if (action === '清空用量') return logs.clearUsageData();
        return logs.cleanupUsageLogs(1, Date.parse('2026-02-01T00:00:00Z'));
      };
      await expect(run()).rejects.toMatchObject({ statusCode: 409, message: expect.stringContaining('重试') });
      expect(await snapshot()).toEqual(owned);
      expect(await db.select().from(s.sites).all()).toHaveLength(2);
      expect(await db.select().from(s.settings).all()).toEqual([]);
    });

    it('账号恢复失去租约时不改归属，提交失败时账号和日志一起回滚', async () => {
      const { importBackup } = await import('./backupService.js');
      const restore = () => importBackup({ timestamp: Date.now(), accounts: {
        sites: [{ id: 2, name: 'kept', platform: 'new-api', url: 'https://kept.example.test' }],
        accounts: [], accountTokens: [], tokenRoutes: [], routeChannels: [],
      } });
      const original = await snapshot();
      beforeWrite.mockImplementationOnce(() => setUsage(successor));
      await expect(restore()).rejects.toMatchObject({
        statusCode: 409, result: { committedSections: [], message: expect.stringContaining('稍后重试') },
      });
      expect((await snapshot()).logs).toEqual(original.logs);
      expect(await db.select().from(s.accounts).all()).toMatchObject([{ id: 1 }]);

      await setUsage({ leaseExpiresAt: expired });
      let beforeRollback: number | null | undefined;
      beforeCommit.mockImplementationOnce(async (tx: typeof db) => {
        beforeRollback = (await tx.select().from(s.proxyLogs).get())?.accountId;
        throw new Error('commit failed');
      });
      await expect(restore()).rejects.toMatchObject({ result: { committedSections: [] } });
      expect(beforeRollback).toBeNull();
      expect((await snapshot()).logs).toEqual(original.logs);
      expect(await db.select().from(s.accounts).all()).toMatchObject([{ id: 1 }]);
    });

    it('保留边界写入失败时，同一事务撤销日志删除', async () => {
      const { cleanupUsageLogs } = await import('./logCleanupService.js');
      await db.update(s.analyticsProjectionCheckpoints).set({ lastProxyLogId: 1 }).run();
      const settings = await import('../db/upsertSetting.js');
      const failure = vi.spyOn(settings, 'upsertSetting').mockRejectedValueOnce(new Error('retention write failed'));
      try {
        await expect(cleanupUsageLogs(1, Date.parse('2026-02-01T00:00:00Z'))).rejects.toThrow('retention write failed');
        expect(await db.select().from(s.proxyLogs).all()).toHaveLength(1);
        expect(await db.select().from(s.settings).all()).toEqual([]);
      } finally {
        failure.mockRestore();
      }
    });

    if (dialect !== 'sqlite') {
      it('投影与维护提交前，第二个连接无法取得用量检查点行锁', async () => {
        const other = await createRuntimeSchemaClient({ dialect, connectionString });
        try {
          beforeCommit.mockImplementation(async () => {
            const query = "SELECT lease_token FROM analytics_projection_checkpoints WHERE projector_key = 'usage-aggregates-v1' FOR UPDATE NOWAIT";
            await other.begin();
            try {
              await expect(other.execute(query)).rejects.toMatchObject({ code: dialect === 'mysql' ? 'ER_LOCK_NOWAIT' : '55P03' });
            } finally {
              await other.rollback();
            }
          });
          await projector.runUsageAggregationProjectionPass();
          await projector.runWithUsageAggregationMaintenance(async () => undefined);
          expect(beforeCommit).toHaveBeenCalledTimes(3);
        } finally {
          await other.close();
        }
      });
    }
  });
}
