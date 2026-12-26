import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { RETIRED_UPSTREAM_CLEANUP_KEY } from './retiredUpstreamOwnership.js';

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
    s.settings, s.proxyLogs, s.proxyDebugTraces, s.proxyVideoTasks, s.insightDayUsage, s.events, s.adminSnapshots,
    s.resourceIdentityOperations, s.tokenRoutes, s.sites, s.downstreamApiKeys, s.analyticsProjectionCheckpoints,
  ]) await db.delete(table).run();
});

async function site(id: number, platform: string) {
  await db.insert(s.sites).values({ id, name: platform, url: 'https://shared.example.test', platform }).run();
  await db.insert(s.accounts).values({ id, siteId: id, username: 'test', accessToken: 'fixture' }).run();
}

describe('退出上游一次性清理', () => {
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
    expect(await db.select().from(s.downstreamApiKeys).orderBy(s.downstreamApiKeys.id).all()).toMatchObject([
      { allowedRouteIds: '[]', enabled: false, usedRequests: 77 },
      { allowedRouteIds: '[1]', enabled: true, excludedSiteIds: '[6]', siteWeightMultipliers: '{"6":0.5}', excludedCredentialRefs: '[{"siteId":6}]' },
    ]);
    const setting = async (key: string) => JSON.parse((await db.select().from(s.settings).where(eq(s.settings.key, key)).get()).value);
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
    const records = await import('./operationsRecordService.js');
    const page = await records.queryCheckinLogs(records.operationsQuerySchema.parse({}));
    expect(page.items).toMatchObject([{ accountId: null, siteId: 1, siteName: 'sub2api', canRetry: false }]);
    expect(page.retryAccountIds).toEqual([]);
    const { listCheckinLogs } = await import('./checkinLogService.js');
    expect(await listCheckinLogs({ limit: 10, offset: 0 })).toMatchObject([
      { accounts: { username: '曾用账号' }, sites: { name: 'sub2api' } },
    ]);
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
