import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq, sql } from 'drizzle-orm';
import type { ProxySourceSnapshot } from './proxySourceSnapshot.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

describe('站点运行健康快照持久化', () => {
  const model = 'gpt-4o-mini';
  const failure = { status: 502, modelName: model };
  let dataDir: string;
  let database: typeof import('../db/index.js');
  let settings: typeof import('../db/upsertSetting.js');
  let router: import('./tokenRouter.js').TokenRouter;
  let flush: typeof import('./tokenRouter.js').flushSiteRuntimeHealthPersistence;
  let siteId: number;
  let channelId: number;
  let routeId: number;

  beforeEach(async () => {
    vi.resetModules();
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-site-health-persistence-'));
    vi.stubEnv('DATA_DIR', dataDir);
    await import('../db/migrate.js');
    database = await import('../db/index.js');
    settings = await import('../db/upsertSetting.js');
    const tokenRouter = await import('./tokenRouter.js');
    router = new tokenRouter.TokenRouter();
    flush = tokenRouter.flushSiteRuntimeHealthPersistence;

    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name: 'test', url: 'https://site.example.com', platform: 'new-api',
    }).returning().get();
    siteId = site.id;
    const account = await db.insert(schema.accounts).values({ siteId, accessToken: 'test' }).returning().get();
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: model }).returning().get();
    const channel = await db.insert(schema.routeChannels).values({
      accountId: account.id, routeId: route.id,
    }).returning().get();
    channelId = channel.id;
    routeId = route.id;
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  });

  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    await database.closeDbConnections();
    vi.unstubAllEnvs();
    rmSync(dataDir, { recursive: true });
  });

  async function readSnapshot() {
    const { db, schema } = database;
    const row = await db.select().from(schema.settings)
      .where(eq(schema.settings.key, 'token_router_site_runtime_health_v1')).get();
    assert(row?.value, '设置表中缺少站点运行健康快照');
    return JSON.parse(row.value);
  }

  it('连续刷新会写入第二次健康变化', async () => {
    await router.recordFailure(channelId, failure);
    await flush();
    expect((await readSnapshot()).globalBySiteId[siteId].lastSuccessAtMs).toBeNull();

    await router.recordSuccess(channelId, 120, 0, model);
    await flush();
    expect((await readSnapshot()).globalBySiteId[siteId].recentSuccessCount).toBe(1);
  });

  it('只在身份匹配的通道计数提交后更新健康快照，并保留账号编辑时间', async () => {
    const { db, schema } = database;
    const channel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channelId)).get();
    assert(channel);
    const account = await db.select().from(schema.accounts).where(eq(schema.accounts.id, channel.accountId)).get();
    assert(account);
    const source: ProxySourceSnapshot = {
      version: 1, accountId: account.id, accountIdentityRevision: account.identityRevision,
      siteId, siteName: 'test', platform: 'new-api', credentialType: 'session', provider: null, tokenId: null, tokenRevision: null,
    };
    await router.recordSuccess(channelId, 120, 0, model, account.id, source);
    await flush();
    expect((await readSnapshot()).globalBySiteId[siteId].recentSuccessCount).toBe(1);
    const savedAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    assert(savedAccount);
    expect(savedAccount.updatedAt).toBe(account.updatedAt);

    await router.recordSuccess(channelId, 120, 0, model, account.id, { ...source, accountId: account.id + 1 });
    await db.run(sql`CREATE TRIGGER reject_success BEFORE UPDATE OF success_count ON route_channels
      BEGIN SELECT RAISE(ABORT, 'rejected outcome'); END`);
    await expect(router.recordSuccess(channelId, 120, 0, model, account.id, source)).rejects.toThrow();
    await flush();
    expect((await readSnapshot()).globalBySiteId[siteId].recentSuccessCount).toBe(1);
    const savedChannel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channelId)).get();
    assert(savedChannel);
    expect(savedChannel.successCount).toBe(1);
  });

  it('首次写入失败后再次刷新会重试同一快照', async () => {
    const error = new Error('模拟设置写入失败');
    const writes = vi.spyOn(settings, 'upsertSetting').mockRejectedValueOnce(error);
    await router.recordFailure(channelId, failure);
    await expect(flush()).rejects.toBe(error);

    await flush();
    expect(writes).toHaveBeenCalledTimes(2);
    expect((await readSnapshot()).globalBySiteId[siteId].recentFailureCount).toBe(1);
  });

  it('手动清除后库中不再保留站点和模型熔断', async () => {
    for (let i = 0; i < 3; i++) await router.recordFailure(channelId, failure);
    await flush();
    const before = await readSnapshot();
    expect(before.globalBySiteId[siteId].breakerLevel).toBe(1);
    expect(before.modelBySiteId[siteId][model].breakerLevel).toBe(1);

    const { clearRouteCooldown } = await import('./routeCooldownService.js');
    await clearRouteCooldown(routeId);
    const after = await readSnapshot();
    expect(after.globalBySiteId).toEqual({});
    expect(after.modelBySiteId).toEqual({});
  });

  it.each(['成功', '失败'])('在途写入%s后，两个并发刷新共用一次补写', async (outcome) => {
    const release = Promise.withResolvers<void>();
    const upsert = settings.upsertSetting;
    const writes = vi.spyOn(settings, 'upsertSetting').mockImplementationOnce(async (...args) => {
      await release.promise;
      await upsert(...args);
    });
    await router.recordSuccess(channelId, 120, 0, model);
    const error = new Error('模拟在途写入失败');
    const first = flush();
    const firstResult = outcome === '成功' ? expect(first).resolves.toBeUndefined() : expect(first).rejects.toBe(error);

    await router.recordFailure(channelId, failure);
    const second = flush().then(readSnapshot);
    await router.recordFailure(channelId, failure);
    const third = flush().then(readSnapshot);
    expect(writes).toHaveBeenCalledTimes(1);
    if (outcome === '成功') release.resolve();
    else release.reject(error);

    const [, secondSnapshot, thirdSnapshot] = await Promise.all([firstResult, second, third]);
    expect(writes).toHaveBeenCalledTimes(2);
    expect(secondSnapshot.globalBySiteId[siteId].recentFailureCount).toBe(2);
    expect(thirdSnapshot.globalBySiteId[siteId].recentFailureCount).toBe(2);
  });

  it('重置后忽略尚未完成的旧读取，下次选路仍可恢复快照', async () => {
    const health = await import('./siteRuntimeHealth.js');
    await router.recordFailure(channelId, failure);
    await flush();

    health.resetSiteRuntimeHealthState();
    const restoring = health.ensureSiteRuntimeHealthStateLoaded();
    health.resetSiteRuntimeHealthState();
    await restoring;
    expect(health.getSiteRuntimeHealthDetails(siteId, model).recentSampleCount).toBe(0);

    await health.ensureSiteRuntimeHealthStateLoaded();
    expect(health.getSiteRuntimeHealthDetails(siteId, model).recentSampleCount).toBe(1);
  });

  it('没有新变化时并发刷新等待在途写入且只写一次', async () => {
    const release = Promise.withResolvers<void>();
    const upsert = settings.upsertSetting;
    const writes = vi.spyOn(settings, 'upsertSetting').mockImplementationOnce(async (...args) => {
      await release.promise;
      await upsert(...args);
    });
    await router.recordSuccess(channelId, 120, 0, model);
    const first = flush();
    const onFlushed = vi.fn();
    const second = flush().then(onFlushed);
    const third = flush().then(onFlushed);
    try {
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(onFlushed).not.toHaveBeenCalled();
    } finally {
      release.resolve();
      await Promise.all([first, second, third]);
    }
    expect(writes).toHaveBeenCalledTimes(1);
    expect((await readSnapshot()).globalBySiteId[siteId].recentSuccessCount).toBe(1);
  });
});
