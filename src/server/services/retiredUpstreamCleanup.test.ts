import { getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { RETIRED_UPSTREAM_CLEANUP_KEY } from './retiredUpstreamOwnership.js';
import { toLocalDayKeyFromStoredUtc, toLocalHourStartUtcFromStoredUtc } from './localTimeService.js';
import { captureProxySourceSnapshot } from './proxySourceSnapshot.js';

type Database = typeof import('../db/index.js');
let db: Database['db'];
let s: Database['schema'];
let cleanup: typeof import('./retiredUpstreamCleanup.js')['removeRetiredUpstreams'];

beforeAll(async () => {
  ({ db, schema: s } = await migrateTestDb());
  ({ removeRetiredUpstreams: cleanup } = await import('./retiredUpstreamCleanup.js'));
});

beforeEach(async () => {
  vi.restoreAllMocks();
  for (const table of [
    s.settings, s.proxyLogs, s.checkinLogs, s.proxyDebugTraces, s.proxyVideoTasks, s.insightDayUsage, s.events, s.adminSnapshots,
    s.resourceIdentityOperations, s.tokenRoutes, s.sites, s.downstreamApiKeys, s.analyticsProjectionCheckpoints,
  ]) await db.delete(table).run();
});

async function site(id: number, platform: string) {
  await db.insert(s.sites).values({ id, name: platform, url: 'https://shared.example.test', platform }).run();
  await db.insert(s.accounts).values({ id, siteId: id, username: 'test', accessToken: 'fixture', createdAt: '2025-01-01 00:00:00' }).run();
}

describe('退出上游一次性清理', () => {
  it('模型 Key 操作按站点或账号归属清理，不能误用同号的令牌 ID', async () => {
    await site(1, 'openrouter');
    await site(2, 'one-hub');
    await db.insert(s.accountTokens).values({ id: 1, accountId: 2, name: 'removed', token: 'placeholder' }).run();
    for (const resourceType of ['model-key', 'site-model-key']) {
      for (const resourceId of [1, 2]) {
        await db.insert(s.resourceIdentityOperations).values({
          operationKey: resourceType + resourceId, resourceType, resourceId, expectedRevision: resourceType === 'model-key' ? 1 : 0,
          beforeIdentity: '{}', afterIdentity: '{}', result: '{}',
        }).run();
      }
    }
    await cleanup();
    const rows = await db.select({ key: s.resourceIdentityOperations.operationKey }).from(s.resourceIdentityOperations)
      .orderBy(s.resourceIdentityOperations.operationKey).all();
    expect(rows).toEqual([{ key: 'model-key1' }, { key: 'site-model-key1' }]);
  });

  it('缺少完整快照时按创建时的身份核对签到、调用、通道与调试记录，无法确认时保留并解除关联', async () => {
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    const changed = '2026-02-01 01:00:00';
    const before = '2026-02-01 00:10:00';
    const after = '2026-02-01 02:10:00';
    await db.update(s.accounts).set({ identityRevision: 2 }).run();
    await db.insert(s.tokenRoutes).values({ id: 1, modelPattern: 'demo' }).run();
    for (const id of [1, 2]) {
      await db.insert(s.routeChannels).values({ id, routeId: 1, accountId: id }).run();
      await db.insert(s.resourceIdentityOperations).values({
        operationKey: 'change-' + id, resourceType: 'account', resourceId: id, expectedRevision: 1,
        beforeIdentity: JSON.stringify({ siteId: 3 - id, identityRevision: 1, credentialMode: 'session' }),
        afterIdentity: JSON.stringify({ siteId: id, identityRevision: 2, credentialMode: 'session' }),
        createdAt: changed, result: '{}',
      }).run();
    }
    for (const [index, [accountId, createdAt]] of ([
      [2, before], [2, changed], [2, after], [1, before], [1, changed], [1, after],
    ] as const).entries()) {
      const row = { id: index + 1, accountId, status: 'success', createdAt };
      await db.insert(s.checkinLogs).values(row).run();
      await db.insert(s.proxyLogs).values([
        row,
        { ...row, id: row.id + 10, accountId: null, channelId: accountId },
        { ...row, id: row.id + 20, sourceSnapshot: JSON.stringify({ accountId }) },
      ]).run();
      await db.insert(s.proxyDebugTraces).values({
        id: row.id, selectedAccountId: accountId, selectedChannelId: accountId, downstreamPath: '/test', createdAt,
      }).run();
    }
    await cleanup();
    const expected = [{ id: 1, accountId: null }, { id: 2, accountId: null }, { id: 5, accountId: null }, { id: 6, accountId: 1 }];
    const checks = await db.select({ id: s.checkinLogs.id, accountId: s.checkinLogs.accountId }).from(s.checkinLogs).orderBy(s.checkinLogs.id).all();
    expect(checks).toEqual(expected);
    const traces = await db.select({ id: s.proxyDebugTraces.id, accountId: s.proxyDebugTraces.selectedAccountId })
      .from(s.proxyDebugTraces).orderBy(s.proxyDebugTraces.id).all();
    expect(traces).toEqual(expected);
    const logs = await db.select({ id: s.proxyLogs.id, accountId: s.proxyLogs.accountId, channelId: s.proxyLogs.channelId })
      .from(s.proxyLogs).orderBy(s.proxyLogs.id).all();
    expect(logs).toEqual([0, 10, 20].flatMap((offset) => expected.map((row) => ({
      id: offset + row.id, accountId: offset === 10 ? null : row.accountId,
      channelId: offset === 10 && row.id === 6 ? 1 : null,
    }))));
  });

  it('身份变更不完整时，不能按账号现状删除旧签到和旧调用', async () => {
    await site(1, 'one-api');
    await db.update(s.accounts).set({ identityRevision: 3 }).run();
    await db.insert(s.checkinLogs).values({ id: 1, accountId: 1, status: 'success' }).run();
    await db.insert(s.proxyLogs).values({ id: 1, accountId: 1, status: 'success' }).run();
    await cleanup();
    expect(await db.select().from(s.checkinLogs).all()).toMatchObject([{ accountId: null }]);
    expect(await db.select().from(s.proxyLogs).all()).toMatchObject([{ accountId: null }]);
  });

  it.each(['account', 'channel', 'reference'] as const)('仅有 %s 的历史明细解除关联后，首次统计按已确认的原站点入账且不重复', async (kind) => {
    const { runUsageAggregationProjectionPass: project } = await import('./usageAggregationService.js');
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    await db.update(s.accounts).set({ identityRevision: 2 }).where(eq(s.accounts.id, 2)).run();
    await db.insert(s.tokenRoutes).values({ id: 7, modelPattern: 'demo' }).run();
    await db.insert(s.routeChannels).values({ id: 9, routeId: 7, accountId: 2 }).run();
    await db.insert(s.resourceIdentityOperations).values({
      operationKey: 'migrate', resourceType: 'account', resourceId: 2, expectedRevision: 1,
      beforeIdentity: '{"siteId":1,"identityRevision":1}', afterIdentity: '{"siteId":2,"identityRevision":2}',
      createdAt: '2026-02-01 01:00:00', result: '{}',
    }).run();
    const records = { account: { accountId: 2 }, channel: { channelId: 9 }, reference: { sourceSnapshot: '{"accountId":2}' } };
    await db.insert(s.proxyLogs).values({
      id: 1, ...records[kind],
      status: 'success', modelActual: 'demo', totalTokens: 300, createdAt: '2026-01-31 10:00:00',
    }).run();
    await cleanup();
    const log = await getRequiredRow(db.select().from(s.proxyLogs));
    expect(log).toMatchObject({ channelId: null, accountId: null });
    expect(JSON.parse(log.sourceSnapshot ?? 'null')).toEqual({ version: 1, kind: 'site', siteId: 1, platform: 'sub2api' });
    expect((await project()).processedLogs).toBe(1);
    expect((await project()).processedLogs).toBe(0);
    for (const table of [s.siteDayUsage, s.siteHourUsage, s.modelDayUsage]) {
      expect(await db.select().from(table).all()).toMatchObject([{ siteId: 1, totalCalls: 1, totalTokens: 300 }]);
    }
    expect(await db.select().from(s.insightDayUsage).all()).toMatchObject([
      { siteIdSnapshot: 1, platformSnapshot: 'sub2api', successCount: 1, totalTokens: 300 },
    ]);
  });

  it('明细已过期且在重绑前后分批统计时，只扣回能确认误记在保留站点的请求', async () => {
    const { runUsageAggregationProjectionPass: project } = await import('./usageAggregationService.js');
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    const item = (id: number, accountId: number) => ({
      id, accountId, createdAt: '2026-01-10 00:10:00', status: 'success', totalTokens: 100, estimatedCost: 0.01,
      latencyMs: 11, modelActual: 'shared',
    });
    await db.insert(s.proxyLogs).values([item(1, 1), item(2, 1), item(3, 1), item(4, 2)]).run();
    await project();
    await db.update(s.accounts).set({ siteId: 1, identityRevision: 2 }).where(eq(s.accounts.id, 2)).run();
    await db.insert(s.proxyLogs).values(item(5, 2)).run();
    await project();
    const source = captureProxySourceSnapshot({ account: { id: 2 }, site: { id: 2, name: 'retired', platform: 'one-hub' }, token: null });
    await db.update(s.proxyLogs).set({ sourceSnapshot: JSON.stringify(source) }).where(eq(s.proxyLogs.accountId, 2)).run();
    for (const id of [1, 2]) await db.delete(s.proxyLogs).where(eq(s.proxyLogs.id, id)).run();
    await cleanup();
    await project();
    for (const table of [s.siteDayUsage, s.siteHourUsage, s.modelDayUsage]) {
      expect(await db.select().from(table).all()).toMatchObject([{
        siteId: 1, totalCalls: 3, totalTokens: 300, successCalls: 3, totalLatencyMs: 33, latencyCount: 3,
      }]);
    }
    expect(await db.select().from(s.siteDayUsage).get()).toMatchObject({ totalSummarySpend: expect.closeTo(0.03, 8) });
  });
  it('同桶两次失败分别在重绑前后统计，不丢失已过期的成功记录或拆散计费指标', async () => {
    const { runUsageAggregationProjectionPass: project } = await import('./usageAggregationService.js');
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    const common = { createdAt: '2026-01-10 00:10:00', modelActual: 'shared', totalTokens: 100, latencyMs: 11, estimatedCost: 0.01 };
    await db.insert(s.proxyLogs).values({ ...common, accountId: 1, id: 1, status: 'success' }).run();
    await project();
    await db.delete(s.proxyLogs).where(eq(s.proxyLogs.id, 1)).run();
    // 原站 1 的失败在重绑后投影，原站 2 的失败在重绑前投影，两条实际都记到站点 2。
    await db.update(s.accounts).set({ siteId: 2, identityRevision: 2 }).where(eq(s.accounts.id, 1)).run();
    await db.insert(s.proxyLogs).values([
      { ...common, id: 2, accountId: 1, status: 'failed' },
      { ...common, id: 3, accountId: 2, status: 'failed' },
    ]).run();
    await project();
    await db.update(s.accounts).set({ siteId: 1, identityRevision: 2 }).where(eq(s.accounts.id, 2)).run();
    for (const [id, platform] of [[1, 'sub2api'], [2, 'one-hub']] as const) {
      const source = captureProxySourceSnapshot({ account: { id }, site: { id, name: platform, platform }, token: null });
      await db.update(s.proxyLogs).set({ sourceSnapshot: JSON.stringify(source) }).where(eq(s.proxyLogs.id, id + 1)).run();
    }
    await cleanup();
    for (const table of [s.siteDayUsage, s.siteHourUsage, s.modelDayUsage]) {
      expect(await db.select().from(table).all()).toMatchObject([{
        siteId: 1, totalCalls: 2, successCalls: 1, failedCalls: 1, totalTokens: 200, totalLatencyMs: 22, latencyCount: 2,
      }]);
    }
    expect((await getRequiredRow(db.select().from(s.siteDayUsage))).totalSummarySpend).toBeCloseTo(0.02);
  });

  it.each(['先投影且明细过期', '分批投影'])('%s 时核对原站点汇总，不把无关用量当成待删贡献', async (order) => {
    const { runUsageAggregationProjectionPass } = await import('./usageAggregationService.js');
    await site(1, 'sub2api');
    await site(2, 'one-api');
    const log = (id: number, accountId: number, totalTokens: number) => ({
      id, accountId, totalTokens, createdAt: '2026-03-11 00:10:00', status: 'success', modelActual: 'shared',
      estimatedCost: totalTokens / 1000, latencyMs: totalTokens,
    });
    const expired = order === '先投影且明细过期';
    const kept = expired ? 300 : 200;
    await db.insert(s.proxyLogs).values([log(1, 1, kept), log(2, 2, expired ? 100 : 600)]).run();
    await runUsageAggregationProjectionPass();
    await db.update(s.accounts).set({ siteId: 1, identityRevision: 2 }).where(eq(s.accounts.id, 2)).run();
    if (expired) await db.delete(s.proxyLogs).where(eq(s.proxyLogs.id, 1)).run();
    else {
      await db.insert(s.proxyLogs).values(log(3, 2, 700)).run();
      await runUsageAggregationProjectionPass();
    }
    const source = captureProxySourceSnapshot({
      account: { id: 2 }, site: { id: 2, name: 'retired', platform: 'one-api' }, token: null,
    });
    await db.update(s.proxyLogs).set({ sourceSnapshot: JSON.stringify(source) }).where(eq(s.proxyLogs.accountId, 2)).run();
    await cleanup();
    for (const table of [s.siteDayUsage, s.siteHourUsage, s.modelDayUsage]) {
      expect(await db.select().from(table).all()).toMatchObject([
        { siteId: 1, totalCalls: 1, totalTokens: kept, totalLatencyMs: kept, successCalls: 1 },
      ]);
    }
  });

  it('无来源快照的洞察汇总仅扣回独立检查点以内的退出请求，保留其余明细与历史', async () => {
    const { runUsageAggregationProjectionPass } = await import('./usageAggregationService.js');
    await site(1, 'sub2api');
    await site(2, 'one-api');
    const log = (id: number, accountId: number, totalTokens: number) => ({
      id, accountId, totalTokens, createdAt: '2026-03-12 02:10:00', status: 'success', modelActual: 'shared',
      estimatedCost: totalTokens / 1000, latencyMs: totalTokens, promptTokens: totalTokens - 1, completionTokens: 1,
    });
    await db.insert(s.proxyLogs).values([log(1, 1, 90), log(2, 1, 10), log(3, 2, 300), { ...log(4, 2, 50), modelActual: 'only-retired' }]).run();
    await runUsageAggregationProjectionPass();
    await db.delete(s.proxyLogs).where(eq(s.proxyLogs.id, 2)).run();
    await db.insert(s.proxyLogs).values(log(5, 2, 500)).run();
    await cleanup();
    await runUsageAggregationProjectionPass();
    expect(await db.select().from(s.insightDayUsage).all()).toMatchObject([{
      siteIdSnapshot: 0, platformSnapshot: 'unknown', model: 'shared', totalTokens: 100, successCount: 2,
      promptTokens: 98, completionTokens: 2, estimatedCost: expect.closeTo(0.1, 8), costSamples: 2, latencySum: 100,
    }]);
  });

  it.each(['UTC', 'Asia/Taipei'])('清理时区为 %s 时按实际投影日扣回旧洞察，保护相邻日期', async (zone) => {
    const { runUsageAggregationProjectionPass: project } = await import('./usageAggregationService.js');
    await site(1, 'sub2api');
    await site(2, 'one-api');
    const before = process.env.TZ;
    try {
      // 初次启动与清理时区相同，中间一批日志在另一时区入账。检查点的创建时区不代表所有批次。
      process.env.TZ = zone;
      await project();
      process.env.TZ = zone === 'UTC' ? 'Asia/Taipei' : 'UTC';
      const stamp = '2026-01-10 19:30:00';
      const projectedDay = toLocalDayKeyFromStoredUtc(stamp)!;
      const adjacent = zone === 'UTC' ? '2026-01-10 04:00:00' : '2026-01-11 05:00:00';
      const keptDay = toLocalDayKeyFromStoredUtc(adjacent)!;
      const log = (accountId: number, createdAt: string, totalTokens: number) => ({
        accountId, createdAt, totalTokens, status: 'success', estimatedCost: totalTokens / 1000, modelActual: 'shared',
      });
      await db.insert(s.proxyLogs).values([log(1, adjacent, 900), log(1, stamp, 100), log(2, stamp, 300)]).run();
      await project();
      process.env.TZ = zone;
      expect(toLocalDayKeyFromStoredUtc(stamp)).not.toBe(projectedDay);
      await cleanup();
      await project();
      const actual = await db.select().from(s.insightDayUsage).all();
      expect(actual).toHaveLength(2);
      expect(actual).toContainEqual(expect.objectContaining({ localDay: projectedDay, successCount: 1, totalTokens: 100 }));
      expect(actual).toContainEqual(expect.objectContaining({ localDay: keptDay, successCount: 1, totalTokens: 900 }));
    } finally {
      if (before === undefined) delete process.env.TZ;
      else process.env.TZ = before;
    }
  });

  it('同批跨日请求交错到达时，按当天最后一次扣回的结果重新判定相邻日期', async () => {
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    const { runUsageAggregationProjectionPass: project } = await import('./usageAggregationService.js');
    const before = process.env.TZ;
    try {
      process.env.TZ = 'UTC';
      // 先确定 12 日，再确定 11 日，最后确定 10 日。11 日的保留请求不参与扣回。
      const logs = [10, 11, 12, 11, 10, 12].map((day) => ({
        accountId: 2, modelActual: 'shared', totalTokens: 100, status: 'success', createdAt: `2026-01-${day} 19:30:00`,
      }));
      await db.insert(s.proxyLogs).values([...logs, { ...logs[1], accountId: 1, totalTokens: 7 }]).run();
      await project();
      process.env.TZ = 'Asia/Taipei';
      await cleanup();
      await cleanup();
      expect(await db.select().from(s.insightDayUsage).all()).toMatchObject([
        { localDay: '2026-01-11', model: 'shared', successCount: 1, totalTokens: 7 },
      ]);
    } finally {
      if (before === undefined) delete process.env.TZ;
      else process.env.TZ = before;
    }
  });

  it('跨页重查已消除日期歧义的洞察明细，不依赖旧请求顺序', async () => {
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    const { runUsageAggregationProjectionPass: project } = await import('./usageAggregationService.js');
    const before = process.env.TZ;
    try {
      process.env.TZ = 'UTC';
      const log = { accountId: 2, modelActual: 'shared', totalTokens: 100, status: 'success' };
      await db.insert(s.proxyLogs).values({ ...log, createdAt: '2026-01-10 19:30:00' }).run();
      for (let i = 0; i < 5; i++) {
        await db.insert(s.proxyLogs).values(Array.from({ length: 100 }, () => ({
          accountId: 1, modelActual: 'other', totalTokens: 5, status: 'success', createdAt: '2026-01-10 20:00:00',
        }))).run();
      }
      await db.insert(s.proxyLogs).values({ ...log, createdAt: '2026-01-11 19:30:00' }).run();
      await project();
      process.env.TZ = 'Asia/Taipei';
      await cleanup();
      expect(await db.select().from(s.insightDayUsage).all()).toMatchObject([
        { localDay: '2026-01-10', model: 'other', successCount: 500, totalTokens: 2500 },
      ]);
    } finally {
      if (before === undefined) delete process.env.TZ;
      else process.env.TZ = before;
    }
  });

  it.each(['先投影再重绑', '先重绑再投影'])('%s，按来源纠正跨站用量，保留无明细历史，待投影日志只记一次', async (order) => {
    const { runUsageAggregationProjectionPass } = await import('./usageAggregationService.js');
    await site(1, 'sub2api');
    await site(2, 'one-api');
    await site(3, 'new-api');
    await db.insert(s.accounts).values({ id: 4, siteId: 1, accessToken: 'fixture' }).run();
    const createdAt = '2026-03-10 02:10:00';
    const localDay = toLocalDayKeyFromStoredUtc(createdAt)!;
    const bucketStartUtc = toLocalHourStartUtcFromStoredUtc(createdAt)!;
    const log = (id: number, accountId: number, siteId: number, totalTokens: number, estimatedCost: number, status = 'success') => {
      const platform = ['', 'sub2api', 'one-api', 'new-api'][siteId];
      return {
        id, accountId, totalTokens, estimatedCost, status, createdAt, modelActual: 'shared', latencyMs: id * 10,
        sourceSnapshot: JSON.stringify(captureProxySourceSnapshot({
          account: { id: accountId }, site: { id: siteId, name: platform, platform }, token: null,
        })),
      };
    };
    const logs = [
      log(1, 4, 1, 100, 0.05),
      log(2, 1, 1, 125_000, 0),
      log(3, 2, 2, 1000, 0.7, 'failed'),
      { ...log(4, 2, 2, 1500, 0.9), modelActual: 'retired-only' },
      log(5, 3, 3, 80, 0.6),
      log(6, 4, 1, 8, 0.06, 'failed'),
    ];
    const rebind = async () => {
      for (const id of [1, 2]) {
        await db.update(s.accounts).set({ siteId: 3 - id, identityRevision: 2 }).where(eq(s.accounts.id, id)).run();
      }
    };
    // 用没有快照的输入重现旧投影按当时的账号关联记账，恢复快照后再执行升级。
    await db.insert(s.proxyLogs).values(logs.map((row) => ({ ...row, sourceSnapshot: null }))).run();
    if (order === '先重绑再投影') await rebind();
    expect((await runUsageAggregationProjectionPass()).watermarkId).toBe(6);
    if (order === '先投影再重绑') await rebind();
    for (const row of logs) {
      await db.update(s.proxyLogs).set({ sourceSnapshot: row.sourceSnapshot }).where(eq(s.proxyLogs.id, row.id)).run();
    }
    await db.delete(s.proxyLogs).where(eq(s.proxyLogs.id, 6)).run();
    await db.insert(s.siteDayUsage).values({ localDay: '2025-01-01', siteId: 1, totalCalls: 9, totalTokens: 987 }).run();
    const prior = await db.select().from(s.siteDayUsage).where(eq(s.siteDayUsage.siteId, 3)).get();
    await db.insert(s.proxyLogs).values([log(7, 1, 1, 20, 0.2), log(8, 2, 2, 500, 0.9)]).run();
    await cleanup();
    await cleanup();
    const verify = async (projected: boolean) => {
      const metrics = {
        totalCalls: projected ? 4 : 3, successCalls: projected ? 3 : 2, failedCalls: 1,
        totalTokens: projected ? 125_128 : 125_108, totalLatencyMs: projected ? 160 : 90, latencyCount: projected ? 4 : 3,
      };
      const total = expect.closeTo(projected ? 0.56 : 0.36, 7);
      const siteUsage = { ...metrics, siteId: 1, totalSummarySpend: total, totalSiteSpend: total };
      const days = await db.select().from(s.siteDayUsage).all();
      expect(days).toHaveLength(3);
      expect(days).toContainEqual(prior);
      expect(days).toContainEqual(expect.objectContaining({ localDay: '2025-01-01', siteId: 1, totalCalls: 9, totalTokens: 987 }));
      expect(days).toContainEqual(expect.objectContaining({ ...siteUsage, localDay }));
      expect(await db.select().from(s.siteHourUsage).where(eq(s.siteHourUsage.siteId, 1)).all())
        .toMatchObject([{ ...siteUsage, bucketStartUtc }]);
      expect(await db.select().from(s.modelDayUsage).where(eq(s.modelDayUsage.siteId, 1)).all())
        .toMatchObject([{ ...metrics, localDay, model: 'shared', totalSpend: total }]);
    };
    await verify(false);
    expect(await runUsageAggregationProjectionPass()).toMatchObject({ processedLogs: 1, watermarkId: 7 });
    expect((await runUsageAggregationProjectionPass()).processedLogs).toBe(0);
    await verify(true);
  });

  it('只删除退出平台的配置、通道及可归属历史，同址、同模型和同客户端不影响其他上游', async () => {
    const platforms = ['one-api', 'ONE_HUB', 'donehub', 'Veloera', 'gemini-cli', 'gemini', 'antigravity', 'new-api'];
    await db.insert(s.tokenRoutes).values([
      { id: 1, modelPattern: 'shared', decisionSnapshot: '{"channel":5}' },
      { id: 2, modelPattern: 'old-only' },
      { id: 3, modelPattern: 'mixed-group', routeMode: 'explicit_group', decisionSnapshot: '{}' },
      { id: 4, modelPattern: 'unused' },
    ]).run();
    await db.insert(s.routeGroupSources).values([
      { groupRouteId: 3, sourceRouteId: 1 }, { groupRouteId: 3, sourceRouteId: 2 },
    ]).run();
    const localDay = '2026-01-01';
    for (const [index, platform] of platforms.entries()) {
      const id = index + 1;
      await site(id, platform);
      await db.insert(s.accountTokens).values({ id, accountId: id, name: 'sample', token: 'fixture' }).run();
      await db.insert(s.routeChannels).values({ id, accountId: id, routeId: 1, tokenId: id }).run();
      await db.insert(s.checkinLogs).values({ id, accountId: id, status: 'success' }).run();
      await db.insert(s.siteDayUsage).values({ id, siteId: id, localDay, totalCalls: 1 }).run();
      await db.insert(s.proxyLogs).values({
        id, routeId: 1, accountId: id, channelId: id, clientFamily: 'gemini_cli',
        sourceSnapshot: JSON.stringify({ platform, siteId: id }), status: 'success',
      }).run();
      await db.insert(s.proxyDebugTraces).values({ id, downstreamPath: '/fixture', selectedSitePlatform: platform }).run();
      await db.insert(s.proxyDebugAttempts).values({
        id, traceId: id, attemptIndex: 1, endpoint: 'fixture', requestPath: '/sample', targetUrl: 'https://shared.example.test',
      }).run();
      await db.insert(s.insightDayUsage).values({ id, siteIdSnapshot: id, platformSnapshot: platform, localDay, model: 'shared' }).run();
      await db.insert(s.events).values({ id, relatedType: 'site', relatedId: id, type: 'status', title: 'fixture' }).run();
      await db.insert(s.proxyVideoTasks).values({
        id, publicId: 'v-' + id, upstreamVideoId: 'video', tokenValue: 'fixture', accountId: id, siteUrl: 'https://shared.example.test',
      }).run();
    }
    await db.insert(s.routeChannels).values({ id: 9, accountId: 2, routeId: 2 }).run();
    await db.insert(s.downstreamApiKeys).values([
      { id: 1, key: 'only', name: 'only', allowedRouteIds: '[2]', usedRequests: 77 },
      { id: 2, key: 'mixed', name: 'mixed', allowedRouteIds: '[1,2]', excludedSiteIds: '[5,6]',
        siteWeightMultipliers: '{"5":0.4,"6":0.5}', excludedCredentialRefs: '[{"siteId":5},{"siteId":6}]' },
    ]).run();
    await db.insert(s.settings).values([
      { key: 'payload_rules', value: JSON.stringify({ filter: [
        { models: [{ protocol: 'one-hub', name: '*' }], params: ['x'] },
        { models: [{ protocol: 'oneapi', name: '*' }, { protocol: 'gemini', name: 'a' }], params: ['y'] },
      ] }) },
      { key: 'token_router_site_runtime_health_v1', value: '{"globalBySiteId":{"1":{},"6":{}},"modelBySiteId":{"1":{}}}' },
    ]).run();

    await cleanup();
    for (const table of [s.sites, s.accounts, s.accountTokens, s.routeChannels, s.checkinLogs, s.siteDayUsage,
      s.proxyLogs, s.proxyDebugTraces, s.proxyDebugAttempts, s.insightDayUsage, s.events, s.proxyVideoTasks]) {
      expect(await db.select({ id: table.id }).from(table).orderBy(table.id).all()).toEqual([{ id: 6 }, { id: 7 }, { id: 8 }]);
    }
    expect(await db.select().from(s.tokenRoutes).orderBy(s.tokenRoutes.id).all()).toMatchObject([
      { id: 1, decisionSnapshot: null }, { id: 3, decisionSnapshot: null }, { id: 4 },
    ]);
    expect(await db.select().from(s.routeGroupSources).all()).toMatchObject([{ groupRouteId: 3, sourceRouteId: 1 }]);
    const keys = await db.select().from(s.downstreamApiKeys).orderBy(s.downstreamApiKeys.id).all();
    expect(keys).toMatchObject([{ enabled: false, usedRequests: 77 }, { enabled: true }]);
    // 数据库的 JSON 列可能规范化空格，按实际授权内容断言。
    expect(JSON.parse(keys[0].allowedRouteIds ?? 'null')).toEqual([]);
    expect(JSON.parse(keys[1].allowedRouteIds ?? 'null')).toEqual([1]);
    expect(JSON.parse(keys[1].excludedSiteIds ?? 'null')).toEqual([6]);
    expect(JSON.parse(keys[1].siteWeightMultipliers ?? 'null')).toEqual({ 6: 0.5 });
    expect(JSON.parse(keys[1].excludedCredentialRefs ?? 'null')).toEqual([{ siteId: 6 }]);
    const setting = async (key: string) => {
      const row = await getRequiredRow(db.select().from(s.settings).where(eq(s.settings.key, key)));
      return parseStoredJson(row.value);
    };
    expect(await setting('payload_rules')).toEqual({ filter: [{ models: [{ protocol: 'gemini', name: 'a' }], params: ['y'] }] });
    expect(await setting('token_router_site_runtime_health_v1')).toEqual({ globalBySiteId: { 6: {} }, modelBySiteId: {} });
    expect(await setting(RETIRED_UPSTREAM_CLEANUP_KEY)).toBe(true);
    await cleanup();
    expect(await db.select().from(s.sites).all()).toHaveLength(3);
  });

  it('优先按来源快照清理已换身份和孤立的历史，扫描跨页日志且不误删当前账号', async () => {
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    await db.insert(s.resourceIdentityOperations).values({
      operationKey: 'replacement', resourceType: 'account', resourceId: 1, expectedRevision: 1,
      beforeIdentity: '{"siteId":2,"identityRevision":1}', afterIdentity: '{"siteId":1,"identityRevision":2}', result: '{}',
    }).run();
    await db.insert(s.accountTokens).values([
      { id: 1, accountId: 1, accountIdentityRevision: 1, identityStatus: 'quarantined', name: 'old', token: 'old' },
      { id: 2, accountId: 1, accountIdentityRevision: 2, name: 'active', token: 'active' },
    ]).run();
    for (let i = 0; i < 6; i++) {
      await db.insert(s.proxyLogs).values(Array.from({ length: 100 }, () => ({
        accountId: 1, sourceSnapshot: '{"platform":"one-api","siteId":43}', status: 'success',
      }))).run();
    }
    await db.insert(s.proxyLogs).values([
      { accountId: 2, sourceSnapshot: '{"platform":"sub2api","siteId":1}', status: 'failed' },
      { accountId: 2, sourceSnapshot: null, status: 'retried' },
      { accountId: 1, sourceSnapshot: 'unattributed', status: 'success' },
    ]).run();
    await db.insert(s.events).values({ type: 'status', title: 'unrelated', relatedType: 'settings', relatedId: 2 }).run();
    await cleanup();
    expect(await db.select().from(s.proxyLogs).orderBy(s.proxyLogs.id).all()).toMatchObject([{ status: 'failed' }, { status: 'success' }]);
    expect(await db.select().from(s.accountTokens).all()).toMatchObject([{ id: 2 }]);
    expect(await db.select().from(s.resourceIdentityOperations).all()).toEqual([]);
    expect(await db.select().from(s.events).all()).toMatchObject([{ title: 'unrelated' }]);
  });

  it('同址站点双向重绑后，视频按创建时的身份归属清理并保留原所有者', async () => {
    await site(1, 'new-api');
    await site(2, 'one-hub');
    const changedAt = '2026-03-01 02:00:00';
    const createdBefore = '2026-03-01T01:58:00.000Z';
    const createdAfter = '2026-03-01 02:01:00';
    await db.update(s.accounts).set({ createdAt: '2026-02-01 00:00:00', identityRevision: 2 }).run();
    await db.insert(s.tokenRoutes).values({ id: 1, modelPattern: 'video' }).run();
    for (const id of [1, 2]) {
      await db.insert(s.resourceIdentityOperations).values({
        operationKey: 'move-' + id, resourceType: 'account', resourceId: id, expectedRevision: 1,
        beforeIdentity: JSON.stringify({ siteId: 3 - id, identityRevision: 1 }),
        afterIdentity: JSON.stringify({ siteId: id, identityRevision: 2 }),
        createdAt: changedAt, result: '{}',
      }).run();
      await db.insert(s.accountTokens).values({
        id, accountId: id, accountIdentityRevision: 1, identityStatus: 'quarantined', name: 'previous', token: 'previous-' + id,
      }).run();
      await db.insert(s.routeChannels).values({ id, accountId: id, tokenId: id, routeId: 1, enabled: false }).run();
    }
    const owner = { ownerType: 'managed_key' as const, ownerId: '4' };
    const task = (publicId: string, accountId: number, createdAt: string, tokenValue: string) => ({
      ...owner, publicId, upstreamVideoId: 'upstream', siteUrl: 'https://shared.example.test', tokenValue, createdAt,
      accountId, channelId: createdAt === createdAfter ? null : accountId,
    });
    await db.insert(s.proxyVideoTasks).values([
      task('before-retired', 1, createdBefore, 'rotated'),
      task('before-kept', 2, createdBefore, 'rotated'),
      task('same-second-retired', 1, changedAt, 'previous-1'),
      task('same-second-kept', 2, changedAt, 'previous-2'),
      task('same-second-unsure', 2, changedAt, 'unknown'),
      task('after-kept', 1, createdAfter, 'fixture'),
      task('after-retired', 2, createdAfter, 'fixture'),
    ]).run();
    await cleanup();
    const v = s.proxyVideoTasks;
    expect(await db.select({ id: v.publicId, account: v.accountId, channel: v.channelId, token: v.tokenValue }).from(v).orderBy(v.id).all()).toEqual([
      { id: 'before-kept', account: null, channel: null, token: 'rotated' },
      { id: 'same-second-kept', account: null, channel: null, token: 'previous-2' },
      { id: 'same-second-unsure', account: null, channel: null, token: '' },
      { id: 'after-kept', account: 1, channel: null, token: 'fixture' },
    ]);
    const store = await import('./proxyVideoTaskStore.js');
    const kept = await store.getProxyVideoTaskByPublicIdForOwner('before-kept', owner);
    expect(kept).toMatchObject({ siteUrl: 'https://shared.example.test', upstreamVideoId: 'upstream', accountId: null });
    expect(await store.resolveProxyVideoTaskSite(kept!.accountId)).toBeNull();
    expect(await store.getProxyVideoTaskByPublicIdForOwner('before-kept', { ...owner, ownerId: '5' })).toBeNull();
  });

  it('保留改址前的视频凭据，来源与退出地址或通道矛盾时只留原记录', async () => {
    await site(1, 'new-api');
    await site(2, 'one-hub');
    await db.update(s.sites).set({ url: 'https://new.example.test' }).where(eq(s.sites.id, 1)).run();
    await db.insert(s.siteApiEndpoints).values({ siteId: 2, url: 'https://retired.example.test/' }).run();
    await db.update(s.accounts).set({ identityRevision: 2 }).where(eq(s.accounts.id, 2)).run();
    await db.insert(s.accounts).values({
      id: 3, siteId: 1, identityRevision: 2, accessToken: 'fixture', createdAt: '2025-01-01 00:00:00',
    }).run();
    await db.insert(s.resourceIdentityOperations).values([2, 3].map((resourceId) => ({
      operationKey: 'move-' + resourceId, resourceType: 'account', resourceId, expectedRevision: 1,
      beforeIdentity: '{"siteId":1}', afterIdentity: '{"siteId":2}', createdAt: '2026-03-01 02:00:00', result: '{}',
    }))).run();
    await db.insert(s.tokenRoutes).values({ id: 1, modelPattern: 'video' }).run();
    await db.insert(s.routeChannels).values({ id: 1, accountId: 1, routeId: 1 }).run();
    const task = {
      accountId: 2, siteUrl: 'https://old.example.test', tokenValue: 'previous', createdAt: '2026-03-01 01:00:00',
      ownerType: 'managed_key', ownerId: '4', requestedModel: 'video', actualModel: 'video-1',
      upstreamVideoId: 'origin', statusSnapshot: '{"status":"queued"}', lastUpstreamStatus: 202,
    };
    await db.insert(s.proxyVideoTasks).values([
      { ...task, publicId: 'moved' },
      { ...task, publicId: 'retired-url', siteUrl: 'https://shared.example.test/' },
      { ...task, publicId: 'retired-endpoint', siteUrl: 'https://retired.example.test' },
      { ...task, publicId: 'wrong-channel', channelId: 1 },
      {
        ...task, publicId: 'conflicting-site', accountId: 3, createdAt: '2026-03-01 03:00:00',
        siteUrl: 'https://shared.example.test', tokenValue: 'fixture',
      },
      { ...task, publicId: 'wrong-site', createdAt: '2026-03-01 03:00:00', tokenValue: 'fixture' },
      { ...task, publicId: 'ordinary', accountId: 1, channelId: 1, siteUrl: 'https://new.example.test' },
    ]).run();
    const v = s.proxyVideoTasks;
    const read = () => db.select().from(v).orderBy(v.id).all();
    const before = await read();
    await cleanup();
    expect(await read()).toEqual(before.map((row: typeof v.$inferSelect) => row.publicId === 'ordinary' ? row : {
      ...row, accountId: null, channelId: null, tokenValue: row.publicId === 'moved' ? 'previous' : '',
    }));
  });

  it('视频任务不能只凭当前连接、通道或同址归属，跨页清理也核对站点的备选端点', async () => {
    await site(1, 'one-api');
    await site(2, 'new-api');
    await db.insert(s.siteApiEndpoints).values({ siteId: 1, url: 'https://alternate.example.test/' }).run();
    await db.insert(s.tokenRoutes).values({ id: 1, modelPattern: 'video' }).run();
    await db.insert(s.routeChannels).values({ id: 1, accountId: 1, routeId: 1 }).run();
    const task = { upstreamVideoId: 'video', siteUrl: 'https://shared.example.test', tokenValue: 'fixture', accountId: 1 };
    for (let page = 0; page < 5; page++) {
      await db.insert(s.proxyVideoTasks).values(Array.from({ length: 100 }, (_, i) => ({
        ...task, publicId: 'removed-' + (page * 100 + i),
      }))).run();
    }
    await db.insert(s.proxyVideoTasks).values([
      { ...task, publicId: 'wrong-token', tokenValue: 'FIXTURE' },
      { ...task, publicId: 'wrong-token-space', tokenValue: 'fixture ' },
      { ...task, publicId: 'wrong-endpoint', siteUrl: 'https://other.example.test' },
      { ...task, publicId: 'wrong-time', createdAt: '2000-01-01 00:00:00' },
      { ...task, publicId: 'only-url', accountId: null },
      { ...task, publicId: 'missing-credential', accountId: null, channelId: 1, tokenValue: 'unknown' },
      { ...task, publicId: 'endpoint', siteUrl: 'https://alternate.example.test' },
    ]).run();
    await cleanup();
    const v = s.proxyVideoTasks;
    expect(await db.select({ id: v.publicId, account: v.accountId, channel: v.channelId, token: v.tokenValue }).from(v).orderBy(v.id).all())
      .toEqual(['wrong-token', 'wrong-token-space', 'wrong-endpoint', 'wrong-time', 'only-url', 'missing-credential']
        .map((id) => ({ id, account: null, channel: null, token: '' })));
  });

  it('多次重绑时只清理能定位到退出代次的视频，缺失前序变更不能倒推归属', async () => {
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    await db.update(s.accounts).set({ createdAt: '2026-01-01 00:00:00', identityRevision: 3 }).where(eq(s.accounts.id, 1)).run();
    await db.insert(s.resourceIdentityOperations).values({
      operationKey: 'move-again', resourceType: 'account', resourceId: 1, expectedRevision: 2,
      beforeIdentity: '{"siteId":2,"identityRevision":2}', afterIdentity: '{"siteId":1,"identityRevision":3}',
      createdAt: '2026-03-01 00:00:00', result: '{}',
    }).run();
    await db.insert(s.accountTokens).values([
      { accountId: 1, accountIdentityRevision: 2, identityStatus: 'quarantined', name: 'previous', token: 'previous' },
      { accountId: 1, accountIdentityRevision: 2, identityStatus: 'quarantined', name: 'reused', token: 'fixture' },
    ]).run();
    const task = { upstreamVideoId: 'video', siteUrl: 'https://shared.example.test', accountId: 1, createdAt: '2026-02-01 00:00:00' };
    await db.insert(s.proxyVideoTasks).values([
      { ...task, publicId: 'retired', tokenValue: 'previous' },
      { ...task, publicId: 'unknown', tokenValue: 'rotated' },
      { ...task, publicId: 'ambiguous', tokenValue: 'fixture', createdAt: '2026-03-01 00:00:00' },
    ]).run();
    await cleanup();
    const v = s.proxyVideoTasks;
    expect(await db.select({ id: v.publicId, account: v.accountId, token: v.tokenValue }).from(v).orderBy(v.id).all())
      .toEqual([{ id: 'unknown', account: null, token: '' }, { id: 'ambiguous', account: null, token: '' }]);
  });

  it('跨站重绑后按当时的站点保护非目标签到，解除旧关联且不可重试', async () => {
    await site(1, 'sub2api');
    await site(2, 'one-hub');
    const history = (accountId: number, siteId: number, platform: string) => ({
      accountId, status: 'failed',
      identitySnapshot: JSON.stringify({
        version: 1, accountId, accountIdentityRevision: 1, credentialType: 'session',
        accountName: '曾用账号', siteName: platform, siteId, platform,
      }),
    });
    await db.insert(s.checkinLogs).values([
      history(1, 2, 'one-hub'), history(2, 1, 'sub2api'), history(2, 2, 'one-hub'),
    ]).run();
    await cleanup();
    const { listCheckinLogs } = await import('./checkinLogQueryService.js');
    const page = await listCheckinLogs({ includeDetached: true });
    expect(page.items).toMatchObject([{ accountId: null, siteId: 1, siteName: 'sub2api', canRetry: false }]);
    expect(page.retryTargets).toEqual([]);
    expect(await listCheckinLogs({ limit: 10, offset: 0 })).toMatchObject({ items: [], total: 0 });
  });

  it('旧版回退重新创建的宿主不因完成标记而漏清理', async () => {
    await cleanup();
    await site(1, 'gemini-cli');
    await site(2, 'antigravity');
    await cleanup();
    expect(await db.select().from(s.sites).all()).toMatchObject([{ id: 2, platform: 'antigravity' }]);
  });

  it('提交失败完整回滚，下一次启动可再次清理', async () => {
    await site(1, 'one-api');
    await db.insert(s.proxyLogs).values({ accountId: 1 }).run();
    const settings = await import('../db/upsertSetting.js');
    const failing = vi.spyOn(settings, 'upsertSetting').mockRejectedValueOnce(new Error('marker write failed'));
    await expect(cleanup()).rejects.toThrow('marker write failed');
    failing.mockRestore();
    expect(await db.select().from(s.sites).all()).toHaveLength(1);
    expect(await db.select().from(s.proxyLogs).all()).toHaveLength(1);
    expect(await db.select().from(s.settings).all()).toHaveLength(0);
    await cleanup();
    expect(await db.select().from(s.sites).all()).toHaveLength(0);
  });
});
