import '../test-fixtures/isolatedDb.js';
import { createRouteApp } from '../test-fixtures/tempDb.js';
import { registerAdminRpc } from '../trpc/index.js';
import { db, externalSqlExecutor, schema as s, switchRuntimeDatabase } from '../db/index.js';
import * as routes from './routeWriteService.js';
import * as channels from './routeChannelWriteService.js';
import * as router from './tokenRouter.js';
import * as sync from './patternRouteChannelSyncService.js';
import { eq, type DrizzleConfig } from 'drizzle-orm';
import type { AsyncBatchRemoteCallback, RemoteCallback } from 'drizzle-orm/sqlite-proxy';
import { afterEach, assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { advanceRestoredPostgresSequences } from '../db/schemaSql.js';
import type { BatchResult } from '../../shared/batchWrite.js';

// 在驱动执行完语句、事务尚未提交时注入异常。查询、行锁、提交和回滚均使用实际数据库。
let beforeSql: ((sql: string) => void) | undefined;
let afterSql: ((sql: string) => void | Promise<void>) | undefined;
function observe<T extends unknown[], R>(execute: (sql: string, ...args: T) => Promise<R>) {
  return async (sql: string, ...args: T) => {
    if (beforeSql) beforeSql(sql.replace(/["`]/g, '').toLowerCase());
    const result = await execute(sql, ...args);
    if (afterSql) await afterSql(sql.replace(/["`]/g, '').toLowerCase());
    return result;
  };
}
vi.mock(import('drizzle-orm/sqlite-proxy'), async (original) => {
  const driver = await original();
  return {
    ...driver,
    drizzle<T extends Record<string, unknown>>(
      query: RemoteCallback,
      batchOrConfig?: AsyncBatchRemoteCallback | DrizzleConfig<T>,
      config?: DrizzleConfig<T>,
    ) {
      return typeof batchOrConfig === 'function'
        ? driver.drizzle(observe(query), batchOrConfig, config)
        : driver.drizzle(observe(query), batchOrConfig ?? config);
    },
  };
});
vi.mock(import('drizzle-orm/mysql-proxy'), async (original) => {
  const driver = await original();
  return { ...driver, drizzle: (query, config) => driver.drizzle(observe(query), config) };
});
vi.mock(import('drizzle-orm/pg-proxy'), async (original) => {
  const driver = await original();
  return { ...driver, drizzle: (query, config, dialect) => driver.drizzle(observe(query), config, dialect) };
});

const snapshot = { decisionSnapshot: '{"previous": true}', decisionRefreshedAt: '2026-01-01 00:00:00' };
const cleared = { decisionSnapshot: null, decisionRefreshedAt: null };
const stats = { successCount: 9, failCount: 4, cooldownUntil: '2099-01-01T00:00:00.000Z' };

for (const [dialect, url] of [
  ['sqlite', ''],
  ['mysql', process.env.DB_PARITY_MYSQL_URL],
  ['postgres', process.env.DB_PARITY_POSTGRES_URL],
] as const) {
  describe.skipIf(dialect !== 'sqlite' && !url)(dialect + ' route and channel writes', () => {
    let app: Awaited<ReturnType<typeof createRouteApp>>;

    beforeAll(async () => {
      await switchRuntimeDatabase(dialect, url!);
      app = await createRouteApp(registerAdminRpc);
    });

    beforeEach(async () => {
      router.invalidateTokenRouterCache();
      for (const table of [s.tokenRoutes, s.sites, s.settings]) await db.delete(table).run();
    });
    afterEach(() => {
      beforeSql = undefined;
      afterSql = undefined;
      vi.restoreAllMocks();
    });

    const readRoute = (id: number) => db.select().from(s.tokenRoutes).where(eq(s.tokenRoutes.id, id)).get();
    const readVersion = async (id: number) => {
      const route = await readRoute(id);
      assert.isDefined(route);
      return route.updatedAt;
    };
    const readChannel = (id: number) => db.select().from(s.routeChannels).where(eq(s.routeChannels.id, id)).get();
    const routeChannels = (id: number): Promise<(typeof s.routeChannels.$inferSelect)[]> =>
      db.select().from(s.routeChannels).where(eq(s.routeChannels.routeId, id)).all();

    // 这些夹具给路由和通道指定了 ID，后续业务写入还要让数据库分配 ID。
    // PostgreSQL 不会随显式 ID 推进序列，复用恢复数据时的处理，保留已分配过的更高值。
    async function seedChannels(...rows: (typeof s.routeChannels.$inferInsert)[]) {
      await db.insert(s.routeChannels).values(rows).run();
      if (dialect === 'postgres') {
        await db.transaction((tx) =>
          advanceRestoredPostgresSequences([s.tokenRoutes, s.routeChannels], externalSqlExecutor(tx)));
      }
    }

    async function seedOwner() {
      await db.insert(s.sites).values({ id: 1, name: 'local', platform: 'new-api', url: 'http://127.0.0.1' }).run();
      await db.insert(s.accounts).values({ id: 1, siteId: 1, accessToken: 'test', apiToken: 'test-api' }).run();
    }

    async function seedToken(tokenId: number, modelName: string) {
      await db.insert(s.accountTokens).values({ id: tokenId, accountId: 1, name: 'test-' + tokenId, token: 'test-' + tokenId }).run();
      await db.insert(s.tokenModelAvailability).values({ tokenId, modelName, available: true }).run();
    }

    async function rebuild() {
      const { rebuildTokenRoutesFromAvailability } = await import('./modelService.js');
      return rebuildTokenRoutesFromAvailability({ rebuildPatternRoutes: true });
    }

    async function seed() {
      await seedOwner();
      await db.insert(s.tokenRoutes).values([
        { id: 10, modelPattern: 'model-a', modelMapping: '{"model-a":"custom"}', ...snapshot },
        { id: 20, modelPattern: 'model-*', displayName: 'wildcard', ...snapshot },
        { id: 30, modelPattern: 'group', displayName: 'group', routeMode: 'explicit_group', ...snapshot },
        { id: 40, modelPattern: 'model-b', enabled: false, ...snapshot },
        { id: 50, modelPattern: 'other-*', ...snapshot },
      ]).run();
      await db.insert(s.routeGroupSources).values({ groupRouteId: 30, sourceRouteId: 10 }).run();
      await seedChannels(
        { id: 101, routeId: 10, accountId: 1, sourceModel: 'custom', manualOverride: true, priority: 3 },
        { id: 102, routeId: 20, accountId: 1, sourceModel: 'custom', manualOverride: false },
      );
    }

    it('refuses 501 or invalid IDs before any writes, and accepts all 500 distinct IDs', async () => {
      const ids = Array.from({ length: 500 }, (_, i) => i + 1);
      await db.insert(s.tokenRoutes).values(ids.map((id) => ({ id, modelPattern: 'test-' + id, ...snapshot }))).run();
      let writes = 0;
      afterSql = (sql) => { if (/^(update|delete|insert)/.test(sql)) writes++; };
      for (const invalid of [501, -1, 0, 3.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
        await expect(routes.setRoutesEnabled([...ids, invalid], false)).rejects.toThrow();
      }
      expect(writes).toBe(0);
      const { result } = await routes.setRoutesEnabled([...ids, 2], false);
      expect(result.items.map((item) => item.id)).toEqual(ids);
      expect(result.summary).toMatchObject({ total: 500, updated: 500, syncNotRequired: 500 });
      expect(await readRoute(500)).toMatchObject({ enabled: false, ...cleared });
    });

    it('reports mixed outcomes in request order and invalidates only affected snapshots', async () => {
      await seed();
      const { result } = await routes.setRoutesEnabled([40, 777, 10, 40], false);
      expect(result.items).toEqual([
        { id: 40, write: 'unchanged', sync: 'notRequired' },
        { id: 777, write: 'failed', reason: 'routeNotFound', sync: 'notRequired' },
        { id: 10, write: 'updated', sync: 'succeeded' },
      ]);
      for (const id of [10, 20, 30]) expect(await readRoute(id)).toMatchObject(cleared);
      for (const id of [40, 50]) expect(await readRoute(id)).toMatchObject(snapshot);
      expect(await readChannel(101)).toMatchObject({ enabled: true, manualOverride: true });
      expect(await routeChannels(20)).toEqual([]);
      await routes.setRoutesEnabled([10], true);
      expect(await routeChannels(20)).toMatchObject([{ enabled: true, sourceModel: 'custom', priority: 3 }]);
    });

    it('recovers a lost enable receipt by explicit sync without replaying the primary change', async () => {
      await seed();
      await routes.setRoutesEnabled([10], false);
      const rebuildPattern = vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern')
        .mockRejectedValueOnce(new Error('sync failure'));
      let writes = 0;
      afterSql = (sql) => { if (/^update token_routes set .*enabled =/.test(sql)) writes++; };
      await routes.setRoutesEnabled([10], true);
      expect(await readRoute(10)).toMatchObject({ enabled: true });
      const repeated = await routes.setRoutesEnabled([10], true);
      expect(repeated.result.items).toEqual([{ id: 10, write: 'unchanged', sync: 'notRequired' }]);
      expect(repeated.retryRouteIds).toEqual([]);
      expect(rebuildPattern).toHaveBeenCalledTimes(1);
      expect(await routeChannels(20)).toEqual([]);
      const retry = await routes.retryRouteChannelSync([20]);
      expect(retry.summary).toMatchObject({ updated: 0, syncSucceeded: 1 });
      expect(writes).toBe(1);
      expect((await new router.TokenRouter().selectChannel('wildcard'))?.channel.routeId).toBe(20);
    });

    it('records manual disable even when the automatic copy already follows a disabled source', async () => {
      await seed();
      await channels.updateRouteChannel(101, { enabled: false });
      const [copy] = await routeChannels(20);
      expect(copy).toMatchObject({ manualOverride: false, enabled: false });
      const checked = await channels.updateRouteChannel(copy.id, { expectedRouteId: 20 });
      expect(checked.result.items[0].write).toBe('unchanged');
      const saved = await channels.updateRouteChannel(copy.id, { enabled: false });
      expect(saved.result.items[0].write).toBe('updated');
      expect((await channels.updateRouteChannel(copy.id, { enabled: false })).result.items[0].write).toBe('unchanged');
      await channels.updateRouteChannel(101, { enabled: true });
      await routes.retryRouteChannelSync([20]);
      expect(await routeChannels(20)).toMatchObject([{ id: copy.id, manualOverride: true, enabled: false }]);
      expect(await new router.TokenRouter().selectChannel('wildcard')).toBeNull();
    });

    it('reports positive safe IDs outside the database integer range as missing', async () => {
      await seed();
      const large = Number.MAX_SAFE_INTEGER;
      const saved = await routes.setRoutesEnabled([40, large], false);
      expect(saved.result.items.map((item) => item.write)).toEqual(['unchanged', 'failed']);
      expect((await channels.updateRouteChannel(large, { enabled: false })).result.items[0].reason).toBe('channelNotFound');
      expect((await routes.retryRouteChannelSync([large])).items[0].reason).toBe('patternRouteNotFound');
    });

    it.each(['route', 'channel'])('rolls back every %s write, snapshot and automatic constraint on database error', async (kind) => {
      await seed();
      let invalidated = false;
      afterSql = (sql) => {
        if (sql.startsWith('update token_routes') && sql.includes('decision_snapshot')) {
          invalidated = true;
          throw new Error('forced snapshot failure');
        }
      };
      const operation = kind === 'route'
        ? routes.setRoutesEnabled([10, 30, 777], false)
        : channels.updateRouteChannels([{ id: 101, enabled: false }, { id: 777, priority: 2 }]);
      await expect(operation).rejects.toThrow();
      expect(invalidated).toBe(true);
      for (const id of [10, 20, 30]) expect(await readRoute(id)).toMatchObject({ ...snapshot, enabled: true });
      expect(await readChannel(101)).toMatchObject({ enabled: true });
      expect(await readChannel(102)).toMatchObject({ enabled: true });
    });

    it.each(['route', 'channel'])('cannot route through disabled %s even before failed sync, and retries only sync', async (kind) => {
      await seed();
      const engine = new router.TokenRouter();
      for (const model of ['model-a', 'wildcard', 'group']) expect(await engine.selectChannel(model), model).not.toBeNull();
      let primaryWrites = 0;
      afterSql = (sql) => {
        if (/^update (token_routes|route_channels) set .*enabled =/.test(sql)) primaryWrites++;
      };
      const selected: unknown[] = [];
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockImplementationOnce(async () => {
        for (const model of ['model-a', 'wildcard', 'group']) selected.push(await engine.selectChannel(model));
        throw new Error('sensitive driver message');
      });
      const response = await app.inject(kind === 'route'
        ? { method: 'POST', url: '/api/trpc/routes.setEnabled', payload: { ids: [10], enabled: false } }
        : { method: 'POST', url: '/api/trpc/routes.updateChannels', payload: { updates: [{ id: 101, enabled: false }] } });
      expect(response.statusCode).toBe(200);
      expect(response.body).not.toContain('sensitive driver message');
      const { result, retryRouteIds } = response.json().result.data;
      expect(selected).toEqual([null, null, null]);
      expect(result.items).toEqual([{
        id: kind === 'route' ? 10 : 101, write: 'updated', sync: 'failed', syncReason: 'channelSyncFailed',
      }]);
      expect(retryRouteIds).toEqual([20]);
      expect(kind === 'route' ? await readRoute(10) : await readChannel(101)).toMatchObject({ enabled: false });
      for (const id of [10, 20, 30]) expect(await readRoute(id)).toMatchObject(cleared);
      expect(primaryWrites).toBe(1);
      const recovery = await app.inject({ method: 'POST', url: '/api/trpc/routes.retrySync', payload: { ids: retryRouteIds } });
      expect(recovery.statusCode).toBe(200);
      const retry: BatchResult = recovery.json().result.data;
      expect(retry.items).toEqual([{ id: 20, write: 'unchanged', sync: 'succeeded' }]);
      expect(retry.summary.updated).toBe(0);
      expect(primaryWrites).toBe(1);
      expect(await engine.selectChannel('wildcard')).toBeNull();
      if (kind === 'channel') {
        expect(await routeChannels(20)).toMatchObject([{ enabled: false, sourceModel: 'custom' }]);
        await channels.updateRouteChannel(101, { enabled: true });
        expect((await engine.selectChannel('wildcard'))?.channel.routeId).toBe(20);
      }
    });

    it.each([
      ['route', 'model-a'], ['route', 'group'], ['channel', 'model-a'], ['channel', 'group'],
    ])('cannot refill caches after disabling a %s while loading %s', async (kind, model) => {
      await seed();
      const engine = new router.TokenRouter();
      const loaded = Promise.withResolvers<void>();
      const resume = Promise.withResolvers<void>();
      afterSql = (sql) => {
        const fragment = kind === 'route' ? 'from token_routes where token_routes.enabled' : 'from route_channels inner join accounts';
        if (!sql.includes(fragment)) return;
        afterSql = undefined;
        loaded.resolve();
        return resume.promise;
      };
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValue(new Error('sync failure'));
      const pending = engine.previewSelectedChannel(model);
      try {
        await Promise.race([loaded.promise, pending.then(() => { throw new Error('routing query did not pause'); })]);
        const saved = kind === 'route'
          ? await routes.setRoutesEnabled([10], false)
          : await channels.updateRouteChannel(101, { enabled: false });
        expect(saved.retryRouteIds).toEqual([20]);
      } finally {
        resume.resolve();
        await pending;
      }
      for (const name of [model, 'group', 'model-a', 'wildcard']) expect(await engine.selectChannel(name), name).toBeNull();
    });

    it.each(['route', 'channel'])('keeps fresh reads safe when parallel queries race a %s disable and failed sync', async (kind) => {
      await seed();
      const engine = new router.TokenRouter();
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValue(new Error('sync failure'));
      const [saved] = await Promise.all([
        kind === 'route' ? routes.setRoutesEnabled([10], false) : channels.updateRouteChannel(101, { enabled: false }),
        engine.previewSelectedChannel('model-a'), engine.previewSelectedChannel('group'), engine.previewSelectedChannel('wildcard'),
      ]);
      expect(saved.retryRouteIds).toEqual([20]);
      for (const name of ['group', 'model-a', 'wildcard']) expect(await engine.selectChannel(name), name).toBeNull();
    });

    it.each([false, true])('更换默认令牌后复用原通道，不绕过手动停用（手动=%s）', async (manualOverride) => {
      await seedOwner();
      await seedToken(21, 'model-a');
      await db.insert(s.tokenRoutes).values({ id: 10, modelPattern: 'model-a', ...snapshot }).run();
      const original = {
        id: 101, routeId: 10, accountId: 1, manualOverride, enabled: !manualOverride, priority: 3, successCount: 9,
      };
      await seedChannels({ ...original, tokenId: 21 });

      // 旧令牌被移除时外键会把通道的 tokenId 置空。
      await db.delete(s.accountTokens).where(eq(s.accountTokens.id, 21)).run();
      await seedToken(22, 'model-a');
      await db.update(s.accountTokens).set({ isDefault: true }).where(eq(s.accountTokens.id, 22)).run();

      const { rebuildTokenRoutesFromAvailability } = await import('./modelService.js');
      const result = await rebuildTokenRoutesFromAvailability();
      const selected = await new router.TokenRouter().previewSelectedChannel('model-a');
      expect(selected?.channel.id ?? null).toBe(manualOverride ? null : 101);
      expect(await routeChannels(10)).toMatchObject([{ ...original, tokenId: 22 }]);
      expect(await readRoute(10)).toMatchObject(cleared);
      expect(result).toMatchObject({ createdChannels: 0, removedChannels: 0 });

      await rebuildTokenRoutesFromAvailability();
      expect(await routeChannels(10)).toMatchObject([{ ...original, tokenId: 22 }]);
    });

    it('多个空绑定优先复用手动通道，保留另一个令牌的通道', async () => {
      await seedOwner();
      await seedToken(21, 'model-a');
      await seedToken(22, 'model-a');
      await db.update(s.accountTokens).set({ isDefault: true }).where(eq(s.accountTokens.id, 22)).run();
      await db.insert(s.tokenRoutes).values({ id: 10, modelPattern: 'model-a' }).run();
      const owner = { routeId: 10, accountId: 1 };
      await seedChannels(
        { ...owner, id: 101 },
        { ...owner, id: 102, manualOverride: true, enabled: false, ...stats },
        { ...owner, id: 103, tokenId: 21 },
      );

      expect(await rebuild()).toMatchObject({ createdChannels: 0, removedChannels: 1 });
      expect(await readChannel(101)).toBeUndefined();
      expect(await readChannel(102)).toMatchObject({ tokenId: 22, manualOverride: true, enabled: false, ...stats });
      expect(await readChannel(103)).toMatchObject({ tokenId: 21, enabled: true });
    });

    it.each(['site model', 'allowlist', 'brand', 'site', 'account', 'token policy', 'stale token'])(
      'honors the %s filter during rebuild, wildcard re-enable and recovery', async (filter) => {
        await seed();
        const { config } = await import('../config.js');
        const { rebuildTokenRoutesFromAvailability } = await import('./modelService.js');
        const modelName = 'gpt-4o';
        const engine = new router.TokenRouter();
        await db.update(s.tokenRoutes).set({ modelPattern: 'gpt-*' }).where(eq(s.tokenRoutes.id, 50)).run();
        await db.insert(s.accountTokens).values({
          id: 9, accountId: 1, name: 'test', token: 'test-token',
          modelAllowlist: filter === 'token policy' ? '["another-model"]' : null,
          accountIdentityRevision: filter === 'stale token' ? 7 : 1,
        }).run();
        await db.insert(s.tokenModelAvailability).values({ tokenId: 9, modelName, available: true }).run();
        if (filter === 'site model') await db.insert(s.siteDisabledModels).values({ siteId: 1, modelName: 'GPT-4o' }).run();
        if (filter === 'site') await db.update(s.sites).set({ status: 'disabled' }).run();
        if (filter === 'account') await db.update(s.accounts).set({ status: 'disabled' }).run();
        const { globalAllowedModels, globalBlockedBrands } = config;
        const check = async () => {
          expect(await routeChannels(50)).toEqual([]);
          expect(await engine.previewSelectedChannel(modelName)).toBeNull();
        };
        try {
          if (filter === 'allowlist') config.globalAllowedModels = ['another-model'];
          if (filter === 'brand') config.globalBlockedBrands = ['OpenAI'];
          await rebuildTokenRoutesFromAvailability({ rebuildPatternRoutes: true });
          await check();
          await routes.setRoutesEnabled([50], false);
          expect((await routes.setRoutesEnabled([50], true)).result.items[0].sync).toBe('succeeded');
          await check();
          expect((await routes.retryRouteChannelSync([50])).items[0].sync).toBe('succeeded');
          await check();
        } finally {
          Object.assign(config, { globalAllowedModels, globalBlockedBrands });
        }
      },
    );

    describe.each(['single', 'batch'])('%s wildcard enable', (kind) => {
      it.each(['site model', 'brand', 'allowlist', 'site', 'account'])(
        'revokes an existing copy blocked by the %s filter before failed sync', async (policy) => {
          await seedOwner();
          await seedToken(21, 'gpt-4o');
          const { config } = await import('../config.js');
          const { globalAllowedModels, globalBlockedBrands } = config;
          const wildcard = await routes.createRoute({ modelPattern: 'gpt-*', displayName: 'wildcard' });
          const id = wildcard.result.items[0].id;
          await rebuild();
          await routes.setRoutesEnabled([id], false);
          try {
            if (policy === 'site model') await db.insert(s.siteDisabledModels).values({ siteId: 1, modelName: 'gpt-4o' }).run();
            if (policy === 'brand') config.globalBlockedBrands = ['OpenAI'];
            if (policy === 'allowlist') config.globalAllowedModels = ['other-model'];
            if (policy === 'site') await db.update(s.sites).set({ status: 'disabled' }).run();
            if (policy === 'account') await db.update(s.accounts).set({ status: 'disabled' }).run();
            await rebuild();
            expect(await routeChannels(id)).toMatchObject([{ tokenId: 21, enabled: true, manualOverride: false }]);
            const engine = new router.TokenRouter();
            const selected: unknown[] = [];
            vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockImplementationOnce(async () => {
              selected.push(await engine.selectChannel('gpt-4o'), await engine.selectChannel('wildcard'));
              throw new Error('sync failure');
            });
            const saved = kind === 'single'
              ? await routes.updateRoute(id, { enabled: true })
              : await routes.setRoutesEnabled([id], true);
            expect(saved.result.items[0]).toMatchObject({ id, write: 'updated', sync: 'failed' });
            expect(saved.retryRouteIds).toEqual([id]);
            expect(selected).toEqual([null, null]);
            expect(await engine.selectChannel('gpt-4o')).toBeNull();
            expect(await engine.selectChannel('wildcard')).toBeNull();
            expect(await routeChannels(id)).toEqual([]);
            expect((await routes.retryRouteChannelSync([id])).items[0].sync).toBe('succeeded');
            expect(await routeChannels(id)).toEqual([]);
          } finally {
            Object.assign(config, { globalAllowedModels, globalBlockedBrands });
          }
        },
      );
    });

    it('checks exact source exclusions separately for each wildcard enabled in a batch', async () => {
      await seedOwner();
      await seedToken(21, 'x/model-a');
      await seedToken(22, 'y/model-a');
      await db.insert(s.tokenRoutes).values([
        { id: 10, modelPattern: 'x/model-a', enabled: false },
        { id: 20, modelPattern: 'x/*', enabled: false },
        { id: 30, modelPattern: 'y/*', enabled: false },
      ]).run();
      await seedChannels(
        { id: 101, routeId: 20, accountId: 1, tokenId: 21, sourceModel: 'x/model-a' },
        { id: 102, routeId: 30, accountId: 1, tokenId: 22, sourceModel: 'y/model-a' },
      );
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValue(new Error('sync failure'));
      const saved = await routes.setRoutesEnabled([20, 30], true);
      expect(saved.result.summary.syncFailed).toBe(2);
      expect(await routeChannels(20)).toEqual([]);
      expect(await routeChannels(30)).toMatchObject([{ id: 102, sourceModel: 'y/model-a' }]);
    });

    it('rolls back revocation, enable and snapshot invalidation together and preserves manual channels', async () => {
      await seed();
      await routes.setRoutesEnabled([20], false);
      await db.insert(s.siteDisabledModels).values({ siteId: 1, modelName: 'custom' }).run();
      await seedChannels({
        id: 103, routeId: 20, accountId: 1, sourceModel: 'custom', manualOverride: true, enabled: false,
      });
      await db.update(s.tokenRoutes).set(snapshot).where(eq(s.tokenRoutes.id, 20)).run();
      let revoked = false;
      afterSql = (sql) => {
        if (sql.startsWith('delete from route_channels')) revoked = true;
        if (sql.startsWith('update token_routes') && sql.includes('decision_snapshot')) throw new Error('snapshot failure');
      };
      await expect(routes.setRoutesEnabled([20], true)).rejects.toThrow();
      expect(revoked).toBe(true);
      expect(await readRoute(20)).toMatchObject({ ...snapshot, enabled: false });
      expect(await readChannel(102)).toMatchObject({ enabled: true });
      afterSql = undefined;
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      await routes.setRoutesEnabled([20], true);
      expect(await routeChannels(20)).toMatchObject([{ id: 103, manualOverride: true, enabled: false }]);
      expect(await readRoute(20)).toMatchObject({ ...cleared, enabled: true });
    });

    async function seedPool() {
      await seedOwner();
      await db.update(s.sites).set({ platform: 'codex' }).run();
      await db.update(s.accounts).set({ oauthProvider: 'codex', oauthAccountKey: 'first', apiToken: null }).run();
      await db.insert(s.accounts).values({
        id: 2, siteId: 1, accessToken: 'test-2', oauthProvider: 'codex', oauthAccountKey: 'second',
      }).run();
      await db.insert(s.oauthRouteUnits).values({ id: 6, siteId: 1, provider: 'codex', name: 'test-pool', enabled: true }).run();
      await db.insert(s.oauthRouteUnitMembers).values([1, 2].map((accountId) => ({ unitId: 6, accountId, sortOrder: accountId }))).run();
    }

    it('keeps the same pool copy when a different account supports the pair on another exact route', async () => {
      await seedPool();
      await db.insert(s.tokenRoutes).values([
        { id: 10, modelPattern: 'model-a' }, { id: 20, modelPattern: 'model-*' }, { id: 40, modelPattern: 'model-b' },
      ]).run();
      const pair = { sourceModel: 'shared', oauthRouteUnitId: 6 };
      await seedChannels(
        { id: 101, routeId: 10, accountId: 1, ...pair },
        { id: 102, routeId: 20, accountId: 1, ...pair, ...stats, manualOverride: false },
        { id: 103, routeId: 40, accountId: 2, ...pair },
      );
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      const saved = await routes.setRoutesEnabled([10], false);
      expect(saved.retryRouteIds).toEqual([20]);
      expect(await routeChannels(20)).toMatchObject([{ id: 102, ...pair, ...stats }]);
      expect((await routes.retryRouteChannelSync([20])).items[0].sync).toBe('succeeded');
      expect(await routeChannels(20)).toMatchObject([{ id: 102, ...pair, ...stats, accountId: 2 }]);
      await routes.setRoutesEnabled([40], false);
      expect(await routeChannels(20)).toEqual([]);
    });

    it('keeps a pool while any member can route and removes it after the last member is disabled', async () => {
      await seedPool();
      const modelName = 'gpt-5.4';
      await db.insert(s.modelAvailability).values([1, 2].map((accountId) => ({ accountId, modelName, available: true }))).run();
      const wildcard = await routes.createRoute({ modelPattern: 'gpt-*', displayName: 'wildcard' });
      const id = wildcard.result.items[0].id;
      await rebuild();
      const [copy] = await routeChannels(id);
      expect(copy).toMatchObject({ oauthRouteUnitId: 6, accountId: 1, sourceModel: modelName });
      await db.update(s.accounts).set({ status: 'disabled' }).where(eq(s.accounts.id, 1)).run();
      await rebuild();
      const engine = new router.TokenRouter();
      expect((await engine.selectChannel(modelName))?.account.id).toBe(2);
      expect((await engine.selectChannel('wildcard'))?.account.id).toBe(2);
      await routes.setRoutesEnabled([id], false);
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      expect((await routes.setRoutesEnabled([id], true)).retryRouteIds).toEqual([id]);
      expect((await engine.selectChannel('wildcard'))?.account.id).toBe(2);
      expect((await routes.retryRouteChannelSync([id])).items[0].sync).toBe('succeeded');
      expect((await engine.selectChannel('wildcard'))?.account.id).toBe(2);
      expect(await routeChannels(id)).toMatchObject([{ id: copy.id, oauthRouteUnitId: 6 }]);
      await db.update(s.accounts).set({ status: 'disabled' }).where(eq(s.accounts.id, 2)).run();
      await routes.retryRouteChannelSync([id]);
      expect(await routeChannels(id)).toEqual([]);
      expect(await engine.selectChannel('wildcard')).toBeNull();
      await db.update(s.accounts).set({ status: 'active' }).where(eq(s.accounts.id, 2)).run();
      await db.update(s.oauthRouteUnits).set({ enabled: false }).where(eq(s.oauthRouteUnits.id, 6)).run();
      await routes.retryRouteChannelSync([id]);
      expect(await routeChannels(id)).toEqual([]);
      await db.update(s.oauthRouteUnits).set({ enabled: true }).where(eq(s.oauthRouteUnits.id, 6)).run();
      await routes.retryRouteChannelSync([id]);
      expect((await engine.selectChannel('wildcard'))?.account.id).toBe(2);
    });

    it('rechecks the policy of exact sources on recovery and restores eligible copies alongside manual channels', async () => {
      await seed();
      await seedChannels({
        id: 103, routeId: 20, accountId: 1, sourceModel: 'special', manualOverride: true, enabled: false,
      });
      await db.insert(s.siteDisabledModels).values({ siteId: 1, modelName: 'custom' }).run();
      await routes.retryRouteChannelSync([20]);
      expect(await routeChannels(20)).toMatchObject([{ id: 103, enabled: false }]);
      expect(await new router.TokenRouter().previewSelectedChannel('wildcard')).toBeNull();
      await db.delete(s.siteDisabledModels).run();
      await routes.retryRouteChannelSync([20]);
      expect(await routeChannels(20)).toHaveLength(2);
      expect(await readChannel(103)).toMatchObject({ enabled: false, manualOverride: true });
      expect((await new router.TokenRouter().previewSelectedChannel('wildcard'))?.channel.sourceModel).toBe('custom');
    });

    it.each([true, false])('rejects a conflicting auto copy regardless of request order (source first: %s)', async (sourceFirst) => {
      await seed();
      const edits = [{ id: 101, enabled: false }, { id: 102, enabled: true }];
      const { result } = await channels.updateRouteChannels(sourceFirst ? edits : edits.reverse());
      expect(result.items).toEqual(edits.map(({ id }) => id === 101
        ? { id, write: 'updated', sync: 'succeeded' }
        : { id, write: 'failed', reason: 'channelConflict', sync: 'notRequired' }));
      expect(await readChannel(101)).toMatchObject({ enabled: false });
      expect(await routeChannels(20)).toMatchObject([{ enabled: false, manualOverride: false }]);
    });

    it.each([
      { source: 'same', copy: { priority: 1 } },
      { source: 'same', copy: { enabled: false } },
      { source: 'other', copy: { priority: 1 } },
      { source: 'other', copy: { enabled: false } },
      { source: 'other', copy: { enabled: true } },
    ])('detects a stale copy conflict for $copy after editing the $source source', async ({ source, copy }) => {
      await seed();
      await db.update(s.tokenRoutes).set({ enabled: true }).where(eq(s.tokenRoutes.id, 40)).run();
      await db.update(s.routeChannels).set({ enabled: false, priority: 1 }).where(eq(s.routeChannels.id, 101)).run();
      await seedChannels({ id: 103, routeId: 40, accountId: 1, sourceModel: 'model-b' });
      await routes.retryRouteChannelSync([20]);
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      const prior = await channels.updateRouteChannel(101, { priority: 7, enabled: true });
      expect(prior.retryRouteIds).toEqual([20]);
      expect(await readChannel(102)).toMatchObject({ priority: 1, enabled: false });
      const patch = source === 'same' ? { id: 101, sortOrder: 2 } : { id: 103, enabled: false };
      const next = await channels.updateRouteChannels([{ id: 102, ...copy }, patch]);
      expect(next.result.items).toEqual([
        { id: 102, write: 'failed', reason: 'channelConflict', sync: 'notRequired' },
        { id: patch.id, write: 'updated', sync: 'succeeded' },
      ]);
      expect(await readChannel(102)).toMatchObject({ priority: 7, enabled: true, manualOverride: false });
    });

    it('accepts independent edits outside the affected automatic channels', async () => {
      await seed();
      await db.insert(s.tokenRoutes).values({ id: 60, modelPattern: '*', enabled: false }).run();
      await seedChannels(
        { id: 103, routeId: 20, accountId: 1, sourceModel: 'manual', manualOverride: true },
        { id: 104, routeId: 50, accountId: 1, sourceModel: 'other-a' },
        { id: 105, routeId: 60, accountId: 1, sourceModel: 'model-z' },
      );
      const { result } = await channels.updateRouteChannels([
        { id: 103, priority: 6 }, { id: 104, priority: 6 }, { id: 105, priority: 6 }, { id: 101, sortOrder: 2 },
      ]);
      expect(result.summary).toMatchObject({ updated: 4, syncSucceeded: 1, failed: 0 });
      for (const id of [103, 104, 105]) expect(await readChannel(id)).toMatchObject({ priority: 6, manualOverride: true });
    });

    describe('automatic exact channels and management readback', () => {
      let routeId: number;
      let originalId: number;
      beforeEach(async () => {
        await seedOwner();
        await seedToken(21, 'model-a');
        await rebuild();
        const [route] = await db.select().from(s.tokenRoutes).where(eq(s.tokenRoutes.modelPattern, 'model-a')).all();
        routeId = route.id;
        const [original] = await routeChannels(routeId);
        expect(original).toMatchObject({ tokenId: 21, sourceModel: null, manualOverride: false });
        originalId = original.id;
      });
      const readback = async () => {
        const response = await app.inject({ method: 'GET', url: '/api/trpc/routes.channels?input=' + routeId });
        expect(response.statusCode).toBe(200);
        return response.json<{ result: { data: { id: number; tokenId: number; sourceModel: string }[] } }>().result.data;
      };

      it.each(['rpc', 'domain'])('excludes the old automatic channel on %s exact rename', async (entry) => {
        const engine = new router.TokenRouter();
        expect((await engine.selectChannel('model-a'))?.channel.tokenId).toBe(21);
        if (entry === 'rpc') {
          const response = await app.inject({ method: 'POST', url: '/api/trpc/routes.update', payload: { id: routeId, modelPattern: 'model-b' } });
          expect(response.statusCode).toBe(200);
        } else {
          expect((await routes.updateRoute(routeId, { modelPattern: 'model-b' })).result.items[0].write).toBe('updated');
        }
        expect(await readback()).toEqual([]);
        expect(await engine.selectChannel('model-b')).toBeNull();
      });

      it('rejects an explicit source that changes display-name dispatch despite the same logical key', async () => {
        await db.insert(s.tokenModelAvailability).values({ tokenId: 21, modelName: 'custom', available: true }).run();
        await routes.updateRoute(routeId, { displayName: 'alias', modelMapping: '{"model-a":"custom"}' });
        const engine = new router.TokenRouter();
        const input = { accountId: 1, tokenId: 21 };
        const saved = await channels.createRouteChannel(routeId, { ...input, sourceModel: 'model-a' });
        expect(saved.result.items[0]).toMatchObject({ write: 'failed', reason: 'channelConflict' });
        expect(saved.channel).toBeNull();
        const same = await channels.createRouteChannel(routeId, { ...input, sourceModel: null });
        expect(same.result.items[0].write).toBe('unchanged');
        expect(same.channel?.id).toBe(originalId);
        expect(await routeChannels(routeId)).toMatchObject([{ id: originalId, sourceModel: null }]);
        expect((await engine.previewSelectedChannel('alias'))?.actualModel).toBe('custom');
        await channels.updateRouteChannel(originalId, { sourceModel: 'model-a' });
        expect((await engine.previewSelectedChannel('alias'))?.actualModel).toBe('model-a');
      });

      it('compares raw source models for duplicates created earlier in the batch', async () => {
        await seedToken(22, 'model-a');
        const input = { accountId: 1, tokenId: 22 };
        const saved = await channels.createRouteChannels(routeId, [
          { id: 1, ...input, sourceModel: 'model-a' },
          { id: 2, ...input, sourceModel: null },
          { id: 3, ...input, sourceModel: 'model-a' },
        ]);
        expect(saved.result.items.map((item) => item.reason ?? item.write)).toEqual(['updated', 'channelConflict', 'unchanged']);
        expect(saved.channels[3]).toEqual(saved.channels[1]);
      });

      it.each(['single', 'batch', 'channel', 'together'])('checks current exact authorizations on %s wildcard enable', async (kind) => {
        const wildcard = await routes.createRoute({ modelPattern: 'model-*', displayName: 'wildcard' });
        const id = wildcard.result.items[0].id;
        const [copy] = await routeChannels(id);
        await routes.setRoutesEnabled([id], false);
        const response = await app.inject(kind === 'channel'
          ? { method: 'POST', url: '/api/trpc/routes.updateChannels', payload: { updates: [{ id: originalId, enabled: false }] } }
          : { method: 'POST', url: '/api/trpc/routes.update', payload: { id: routeId, enabled: false } });
        expect(response.statusCode).toBe(200);
        expect(await readRoute(routeId)).toMatchObject({ enabled: kind === 'channel' });
        expect(await readChannel(originalId)).toMatchObject({ enabled: kind !== 'channel' });
        expect(await routeChannels(id)).toEqual([]);
        // 新入口已经原子撤下副本，再模拟升级前旧入口遗留的副本。
        await db.insert(s.routeChannels).values(copy).run();
        vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
        const saved = kind === 'single'
          ? await routes.updateRoute(id, { enabled: true })
          : await routes.setRoutesEnabled(kind === 'together' ? [id, routeId] : [id], true);
        expect(saved.retryRouteIds).toEqual([id]);
        const engine = new router.TokenRouter();
        if (kind === 'together') {
          expect((await engine.selectChannel('wildcard'))?.channel.id).toBe(copy.id);
        } else {
          expect(await routeChannels(id)).toEqual([]);
          expect(await engine.selectChannel('wildcard')).toBeNull();
          expect(await engine.selectChannel('model-a')).toBeNull();
        }
      });

      it.each(['single', 'batch'])('uses the effective source model for %s channel identity', async (kind) => {
        const create = (tokenId: number) => channels.createRouteChannel(routeId, { accountId: 1, tokenId, sourceModel: 'model-a' });
        await seedToken(22, 'model-a');
        const second = (await create(22)).channel!;
        if (kind === 'batch') await seedToken(23, 'model-a');
        const saved = kind === 'single'
          ? await channels.updateRouteChannel(second.id, { tokenId: 21 })
          : await channels.updateRouteChannels([{ id: originalId, tokenId: 23 }, { id: second.id, tokenId: 23 }]);
        expect(saved.result.items.at(-1)).toMatchObject({ id: second.id, write: 'failed', reason: 'channelConflict' });
        const rows = (await readback()).sort((a, b) => a.id - b.id);
        expect(rows).toMatchObject([
          { id: originalId, tokenId: kind === 'single' ? 21 : 23, sourceModel: 'model-a' },
          { id: second.id, tokenId: 22, sourceModel: 'model-a' },
        ]);
      });
    });

    it('suppresses an existing availability copy when creating a disabled exact route before failed sync', async () => {
      await seedOwner();
      await seedToken(21, 'model-a');
      await seedToken(22, 'model-b');
      const wildcard = await routes.createRoute({ modelPattern: 'model-*', displayName: 'wildcard' });
      const id = wildcard.result.items[0].id;
      const engine = new router.TokenRouter();
      expect((await engine.selectChannel('model-a'))?.channel.tokenId).toBe(21);
      const other = (await engine.selectChannel('model-b'))!.channel.id;
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      const created = await routes.createRoute({ modelPattern: 'model-a', enabled: false });
      expect(created.result.items[0]).toMatchObject({ write: 'updated', sync: 'failed' });
      expect(created.retryRouteIds).toEqual([id]);
      expect(await engine.selectChannel('model-a')).toBeNull();
      expect(await routeChannels(id)).toMatchObject([{ id: other, tokenId: 22 }]);
      expect((await engine.selectChannel('model-b'))?.channel.id).toBe(other);
      await routes.retryRouteChannelSync([id]);
      expect(await engine.selectChannel('model-a')).toBeNull();
      expect(await routeChannels(id)).toMatchObject([{ id: other, tokenId: 22 }]);
    });

    it('keeps the same copy when another active exact route still supplies the disabled model', async () => {
      await seedOwner();
      await seedToken(21, 'model-a');
      const wildcard = await routes.createRoute({ modelPattern: 'model-*', displayName: 'wildcard' });
      const id = wildcard.result.items[0].id;
      const [copy] = await routeChannels(id);
      const other = await routes.createRoute({ modelPattern: 'model-alias', modelMapping: '{"model-alias":"model-a"}' });
      await channels.createRouteChannel(other.result.items[0].id, { accountId: 1, tokenId: 21, sourceModel: 'model-a' });
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      const created = await routes.createRoute({ modelPattern: 'model-a', enabled: false });
      expect(created.retryRouteIds).toEqual([id]);
      expect(await routeChannels(id)).toMatchObject([{ id: copy.id, tokenId: 21 }]);
      await routes.retryRouteChannelSync([id]);
      expect(await routeChannels(id)).toMatchObject([{ id: copy.id, tokenId: 21 }]);
    });

    it('rejects token collisions with existing channels and earlier claims in the same batch', async () => {
      await seed();
      for (const id of [21, 22]) {
        await db.insert(s.accountTokens).values({ id, accountId: 1, name: 'test-' + id, token: 'test-token-' + id }).run();
        await db.insert(s.tokenModelAvailability).values({ tokenId: id, modelName: 'custom', available: true }).run();
      }
      await seedChannels({ id: 103, accountId: 1, routeId: 10, sourceModel: 'custom', tokenId: 21 });
      const single = await channels.updateRouteChannel(101, { tokenId: 21 });
      expect(single.result.items).toEqual([{ id: 101, write: 'failed', reason: 'channelConflict', sync: 'notRequired' }]);
      expect(await readChannel(101)).toMatchObject({ tokenId: null });
      const batch = await channels.updateRouteChannels([{ id: 103, tokenId: 22 }, { id: 101, tokenId: 22 }]);
      expect(batch.result.items).toEqual([
        { id: 103, write: 'updated', sync: 'succeeded' },
        { id: 101, write: 'failed', reason: 'channelConflict', sync: 'notRequired' },
      ]);
      expect(await readChannel(101)).toMatchObject({ tokenId: null });
      expect(await readChannel(103)).toMatchObject({ tokenId: 22 });
    });

    it.each([false, true])('narrows a wildcard without losing retained channels (sync fails: %s)', async (fail) => {
      await seedOwner();
      await seedToken(21, 'model-a');
      await seedToken(22, 'model-aux');
      await seedToken(23, 'model-b');
      const wildcard = await routes.createRoute({ modelPattern: 'model-*', displayName: 'wildcard' });
      const id = wildcard.result.items[0].id;
      const previous = await routeChannels(id);
      expect(previous).toHaveLength(3);
      const cold = previous.find((row) => row.tokenId === 21)!;
      const warm = previous.find((row) => row.tokenId === 22)!;
      await db.update(s.routeChannels).set(stats).where(eq(s.routeChannels.id, cold.id)).run();
      if (fail) vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      const saved = await routes.updateRoute(id, { modelPattern: 'model-a*' });
      expect(saved.result.items[0]).toMatchObject({ write: 'updated', sync: fail ? 'failed' : 'succeeded' });
      const expected = [{ id: cold.id, ...stats }, { id: warm.id }];
      const retained = async () => (await routeChannels(id)).sort((a, b) => a.tokenId! - b.tokenId!);
      expect(await retained()).toMatchObject(expected);
      expect((await new router.TokenRouter().selectChannel('wildcard'))?.channel.id).toBe(warm.id);
      if (fail) {
        expect((await routes.retryRouteChannelSync(saved.retryRouteIds)).items[0].sync).toBe('succeeded');
        expect(await retained()).toMatchObject(expected);
      }
    });

    it('matches a mapped copy by its exact source name when narrowing a wildcard', async () => {
      await seed();
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      await routes.updateRoute(20, { modelPattern: 'model-a*' });
      expect(await routeChannels(20)).toMatchObject([{ id: 102, sourceModel: 'custom' }]);
      await routes.updateRoute(20, { modelPattern: 'model-x' });
      expect(await routeChannels(20)).toEqual([]);
    });

    it('preserves automatic channel identity, counters and cooldown across retries and configuration changes', async () => {
      await seed();
      await routes.retryRouteChannelSync([20]);
      const [{ id }] = await routeChannels(20);
      await db.update(s.routeChannels).set(stats).where(eq(s.routeChannels.id, id)).run();
      router.invalidateTokenRouterCache();
      const engine = new router.TokenRouter();
      expect((await routes.retryRouteChannelSync([20])).items[0].sync).toBe('succeeded');
      expect(await routeChannels(20)).toMatchObject([{ id, ...stats, priority: 3 }]);
      expect(await engine.previewSelectedChannel('wildcard')).toBeNull();
      await channels.updateRouteChannel(101, { priority: 7, weight: 42 });
      expect(await routeChannels(20)).toMatchObject([{ id, ...stats, priority: 7, weight: 42 }]);
      expect(await engine.previewSelectedChannel('wildcard')).toBeNull();
    });

    it('rolls back configuration-only recovery with its snapshot, then invalidates cached configuration on commit', async () => {
      await seed();
      await db.update(s.routeChannels).set({ weight: 42 }).where(eq(s.routeChannels.id, 101)).run();
      const engine = new router.TokenRouter();
      const previous = (await engine.previewSelectedChannel('wildcard'))!.channel.weight;
      afterSql = (sql) => {
        if (sql.startsWith('update token_routes') && sql.includes('decision_snapshot')) throw new Error('snapshot failure');
      };
      expect((await routes.retryRouteChannelSync([20])).items[0].sync).toBe('failed');
      expect(await readChannel(102)).toMatchObject({ weight: previous });
      expect(await readRoute(20)).toMatchObject(snapshot);
      afterSql = undefined;
      expect((await routes.retryRouteChannelSync([20])).items[0].sync).toBe('succeeded');
      expect(await readRoute(20)).toMatchObject(cleared);
      expect((await engine.previewSelectedChannel('wildcard'))?.channel).toMatchObject({ id: 102, weight: 42 });
    });

    it('keeps a shared automatic copy until its final matching exact source is disabled', async () => {
      await seed();
      await db.update(s.tokenRoutes).set({ enabled: true }).where(eq(s.tokenRoutes.id, 40)).run();
      await seedChannels({ id: 103, routeId: 40, accountId: 1, sourceModel: 'custom' });
      expect((await channels.updateRouteChannel(101, { enabled: false })).retryRouteIds).toEqual([]);
      expect(await routeChannels(20)).toMatchObject([{ id: 102, enabled: true }]);
      await channels.updateRouteChannel(101, { enabled: true });
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValue(new Error('sync failure'));
      expect((await routes.setRoutesEnabled([10], false)).retryRouteIds).toEqual([20]);
      expect(await routeChannels(20)).toMatchObject([{ id: 102, enabled: true }]);
      expect((await routes.setRoutesEnabled([40], false)).retryRouteIds).toEqual([20]);
      expect(await routeChannels(20)).toEqual([]);
    });

    it('revokes only the retired account and provider when exact models share an alias', async () => {
      await seed();
      await db.insert(s.accounts).values({ id: 2, siteId: 1, accessToken: 'second', apiToken: 'second-api' }).run();
      await db.update(s.tokenRoutes).set({ modelPattern: 'x/model-a', modelMapping: null }).where(eq(s.tokenRoutes.id, 10)).run();
      await db.update(s.tokenRoutes).set({ modelPattern: '*' }).where(eq(s.tokenRoutes.id, 20)).run();
      await db.update(s.routeChannels).set({ sourceModel: 'x/model-a' }).run();
      await db.insert(s.tokenRoutes).values({ id: 60, modelPattern: 'y/model-a' }).run();
      await seedChannels(
        { id: 103, routeId: 60, accountId: 2, sourceModel: 'y/model-a' },
        { id: 104, routeId: 20, accountId: 2, sourceModel: 'y/model-a' },
      );
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValue(new Error('sync failure'));
      const saved = await routes.setRoutesEnabled([10], false);
      expect(saved.retryRouteIds).toEqual([20]);
      expect(await routeChannels(20)).toMatchObject([{ id: 104 }]);
      expect((await new router.TokenRouter().previewSelectedChannel('wildcard'))?.channel.id).toBe(104);
    });

    it.each(['deleted', 'converted'])('does not suggest retrying a concurrently %s target', async (change) => {
      await seed();
      const [source, target] = await Promise.all([
        routes.setRoutesEnabled([10], false),
        change === 'deleted' ? routes.deleteRoute(20) : routes.updateRoute(20, { modelPattern: 'replacement' }),
      ]);
      expect(target.result.items[0].write).toBe('updated');
      expect(source.retryRouteIds).toEqual([]);
      expect(source.result.items).toEqual([{ id: 10, write: 'updated', sync: 'notRequired' }]);
      expect((await routes.retryRouteChannelSync([20])).items[0].reason).toBe('patternRouteNotFound');
    });

    it('skips stale writes, preserves the first duplicate and serializes concurrent edits', async () => {
      await seed();
      const { result } = await channels.updateRouteChannels([
        { id: 101, priority: 2, sortOrder: 5 }, { id: 777, priority: 3 }, { id: 101, priority: 9 },
      ]);
      expect(result.items.map(({ write }) => write)).toEqual(['updated', 'failed']);
      expect(await readChannel(101)).toMatchObject({ priority: 2, sortOrder: 5, manualOverride: true });
      const repeated = await channels.updateRouteChannel(101, { priority: 2 });
      expect(repeated.result.items[0].write).toBe('unchanged');
      const expected = await readVersion(10);
      const saves = await Promise.all([
        routes.updateRoute(10, { displayName: 'first' }, expected),
        routes.updateRoute(10, { displayName: 'late' }, expected),
      ]);
      expect(saves.map((save) => save.result.items[0].write)).toEqual(['updated', 'failed']);
      const stored = await readRoute(10);
      assert.isDefined(stored);
      expect(stored.displayName).toBe('first');
      expect(stored.updatedAt).not.toBe(expected);
      expect(saves[0].updatedAt).toBe(stored.updatedAt);
      expect(saves[1]).toMatchObject({
        updatedAt: null, result: { items: [{ id: 10, write: 'failed', reason: 'routeChanged' }] },
      });
      const same = await routes.updateRoute(10, { displayName: 'first' }, saves[0].updatedAt);
      expect(same).toMatchObject({
        updatedAt: stored.updatedAt, result: { items: [{ id: 10, write: 'unchanged' }] },
      });
    });

    it('returns its own version when another edit commits during channel sync', async () => {
      await seed();
      const original = await readVersion(10);
      let committed: string | null = null;
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockImplementationOnce(async () => {
        committed = await readVersion(10);
        await routes.updateRoute(10, { displayName: 'other' }, committed);
        throw new Error('sync failure');
      });
      const saved = await routes.updateRoute(10, { enabled: false }, original);
      expect(saved.result.items[0]).toMatchObject({ id: 10, write: 'updated', sync: 'failed' });
      expect(saved.updatedAt).toBe(committed);
      expect(saved.updatedAt).not.toBe(original);
      const retry = await routes.updateRoute(10, { displayName: 'retry' }, saved.updatedAt);
      expect(retry.result.items[0]).toMatchObject({ write: 'failed', reason: 'routeChanged' });
      expect(await readRoute(10)).toMatchObject({ displayName: 'other', enabled: false });
    });

    it('owns group references, source strategy and validation in the same write', async () => {
      await seed();
      const created = await routes.createRoute({
        routeMode: 'explicit_group', displayName: 'new-group', sourceRouteIds: [10, 40, 40], routingPreset: 'stable',
      });
      const id = created.result.items[0].id;
      expect(await readRoute(id)).toMatchObject({ modelPattern: 'new-group', routingStrategy: 'stable_first' });
      expect(await readRoute(10)).toMatchObject({ routingStrategy: 'weighted', ...snapshot });
      expect(await readRoute(40)).toMatchObject({ routingStrategy: 'stable_first', ...cleared });
      for (const sourceRouteIds of [[], [id], [999], [20]]) {
        const rejected = await routes.updateRoute(id, { sourceRouteIds, displayName: 'invalid' });
        expect(rejected.result.items).toEqual([{ id, write: 'failed', reason: 'invalidSourceRoutes', sync: 'notRequired' }]);
      }
      expect(await readRoute(id)).toMatchObject({ modelPattern: 'new-group' });
      const conflict = await routes.updateRoute(id, { routingPreset: 'stable', routingStrategy: 'weighted' });
      expect(conflict.result.items[0]).toMatchObject({ write: 'failed', reason: 'routingStrategyConflict' });
      const refs = await db.select().from(s.routeGroupSources).where(eq(s.routeGroupSources.groupRouteId, id)).all();
      expect(refs).toHaveLength(2);
      const blocked = await channels.createRouteChannels(id, [{ id: 8, accountId: 1 }]);
      expect(blocked.result.items[0]).toMatchObject({ write: 'failed', reason: 'groupChannelsReadOnly' });
    });

    it('keeps manual priority on rematch and refuses a stale recovery targeting an exact route', async () => {
      await seed();
      await db.insert(s.routeChannels).values({
        routeId: 20, accountId: 1, manualOverride: true, sourceModel: 'special', priority: 8, enabled: false,
      }).run();
      const changed = await routes.updateRoute(20, { modelPattern: 'another-*', sourceRouteIds: [] });
      expect(changed.result.items[0]).toMatchObject({ write: 'updated', sync: 'succeeded' });
      expect(await routeChannels(20)).toMatchObject([{ priority: 8, enabled: false, sourceModel: 'special' }]);
      await routes.updateRoute(20, { modelPattern: 'another-exact', sourceRouteIds: [] });
      const recovery = await routes.retryRouteChannelSync([20, 777, 20]);
      expect(recovery.items.map((item) => item.write)).toEqual(['failed', 'failed']);
      expect(await routeChannels(20)).toMatchObject([{ priority: 8, enabled: false, sourceModel: 'special' }]);
    });

    it('uses the current default token, allocates priority and rejects identity and target conflicts', async () => {
      await seed();
      await db.insert(s.accountTokens).values([
        { id: 21, accountId: 1, name: 'default', token: 'test-token', isDefault: true },
        { id: 22, accountId: 1, name: 'old', token: 'old-token', accountIdentityRevision: 5 },
        { id: 23, accountId: 1, name: 'other', token: 'other-token' },
      ]).run();
      await db.insert(s.tokenModelAvailability).values({ tokenId: 21, modelName: 'vendor/custom', available: true }).run();
      const created = await channels.createRouteChannels(10, [
        { id: 3, accountId: 1, tokenId: null, sourceModel: 'custom', priority: 0 },
        { id: 7, accountId: 1, tokenId: 21, sourceModel: 'custom' },
        { id: 8, accountId: 1, tokenId: 21, sourceModel: 'custom', enabled: false },
        { id: 9, accountId: 1, tokenId: 22 },
        { id: 10, accountId: 1, tokenId: 23 },
        { id: 11, accountId: 1, expectedIdentityRevision: 7 },
        { id: 12, accountId: 1, sourceModel: 'another' },
      ]);
      expect(created.result.items.map((item) => item.reason ?? item.write)).toEqual([
        'updated', 'unchanged', 'channelConflict', 'invalidChannelToken', 'unsupportedModel', 'accountChanged', 'updated',
      ]);
      expect(created.channels[7]).toEqual(created.channels[3]);
      expect(await readChannel(created.channels[3]!.id)).toMatchObject({ priority: 0, tokenId: 21, manualOverride: true });
      expect(await readChannel(created.channels[12]!.id)).toMatchObject({ priority: 4, tokenId: 21 });
      const single = await channels.createRouteChannel(10, { accountId: 1, sourceModel: 'custom' });
      expect(single.channel).toEqual({ id: created.channels[3]!.id, tokenId: 21 });
      expect((await channels.updateRouteChannel(101, { tokenId: 22 })).result.items[0].write).toBe('failed');
      expect((await channels.deleteRouteChannel(101, 40)).result.items[0].write).toBe('failed');
      expect((await channels.deleteRouteChannel(101, 10)).result.items[0].write).toBe('updated');
      expect((await channels.deleteRouteChannel(101)).result.items[0].write).toBe('failed');
      expect(await readChannel(101)).toBeUndefined();
    });

    it.skipIf(dialect === 'sqlite')('新增模型与同一令牌的通配请求并发时，既保留新通道也结算一次', async () => {
      const { writeRouteOutcome } = await import('./routeOutcome.js');
      const { captureProxySourceSnapshot } = await import('./proxySourceSnapshot.js');
      await seedOwner();
      await seedToken(21, 'model-a');
      await db.insert(s.tokenRoutes).values({ id: 20, modelPattern: 'model-*' }).run();
      await seedChannels({ id: 101, routeId: 20, accountId: 1, tokenId: 21, sourceModel: 'model-a' });
      await rebuild();
      await db.insert(s.tokenModelAvailability).values({ tokenId: 21, modelName: 'model-b', available: true }).run();

      // 让结算先拿到旧通道，重建开始锁通道时再让结算检查账号和令牌。
      // 如果重建已插入新通道，外键检查和结算就会相互等待。
      const locked = Promise.withResolvers<void>();
      const rebuilding = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      const locksChannels = (sql: string) => sql.includes('from route_channels') && sql.includes('for update');
      afterSql = async (sql) => {
        if (!locksChannels(sql)) return;
        afterSql = undefined;
        locked.resolve();
        await release.promise;
      };
      const settlement = writeRouteOutcome({
        kind: 'success', channelId: 101, latencyMs: 19, cost: 0.04,
        sourceSnapshot: captureProxySourceSnapshot({
          account: { id: 1 }, site: { id: 1, platform: 'new-api', name: 'local' }, token: { id: 21 },
        }),
      });
      await Promise.race([locked.promise, settlement]);
      beforeSql = sql => { if (locksChannels(sql)) rebuilding.resolve(); };
      const refresh = rebuild();
      try {
        await Promise.race([rebuilding.promise, refresh]);
      } finally {
        release.resolve();
        await Promise.all([settlement, refresh]);
      }
      expect(await readChannel(101)).toMatchObject({ successCount: 1, totalLatencyMs: 19, totalCost: 0.04 });
      expect((await routeChannels(20)).map(row => row.sourceModel).sort()).toEqual(['model-a', 'model-b']);
    });

    it('rolls back a failed derived replacement independently and reports only the affected source', async () => {
      await seed();
      await db.insert(s.tokenRoutes).values({ id: 60, modelPattern: 'other-a', ...snapshot }).run();
      await seedChannels({ id: 103, accountId: 1, routeId: 60, sourceModel: 'other-a' });
      let injected = false;
      afterSql = (sql) => {
        if (!injected && sql.startsWith('insert into route_channels')) {
          injected = true;
          throw new Error('test: failed derived insert');
        }
      };
      const { result, retryRouteIds } = await channels.updateRouteChannels([
        { id: 101, priority: 6 }, { id: 103, priority: 8 },
      ]);
      expect(injected).toBe(true);
      expect(result.summary).toMatchObject({ updated: 2, syncSucceeded: 1, syncFailed: 1 });
      expect(retryRouteIds).toHaveLength(1);
      const failed = retryRouteIds[0];
      expect(result.items.find((item) => item.sync === 'failed')?.id).toBe(failed === 20 ? 101 : 103);
      expect(await routeChannels(failed)).toEqual(failed === 20 ? [expect.objectContaining({ id: 102 })] : []);
      await routes.retryRouteChannelSync(retryRouteIds);
      expect(await routeChannels(20)).toMatchObject([{ priority: 6 }]);
      expect(await routeChannels(50)).toMatchObject([{ priority: 8 }]);
    });

    it('never turns an unexpected insert error into a partial creation receipt', async () => {
      await seed();
      let inserts = 0;
      afterSql = (sql) => {
        if (sql.startsWith('insert into route_channels') && ++inserts === 2) throw new Error('second insert failed');
      };
      await expect(channels.createRouteChannels(10, [
        { id: 8, accountId: 1, sourceModel: 'first' }, { id: 7, accountId: 1, sourceModel: 'second' },
      ])).rejects.toThrow();
      expect(inserts).toBe(2);
      expect(await routeChannels(10)).toMatchObject([{ id: 101 }]);
      expect(await readRoute(10)).toMatchObject(snapshot);
    });

    it('only retires matching automatic copies when two patterns share a channel identity', async () => {
      await seed();
      await db.insert(s.tokenRoutes).values({ id: 60, modelPattern: 'other-b', ...snapshot }).run();
      await seedChannels(
        { id: 103, routeId: 60, accountId: 1, sourceModel: 'custom' },
        { id: 104, routeId: 50, accountId: 1, sourceModel: 'custom' },
        { id: 105, routeId: 20, accountId: 1, sourceModel: 'custom', manualOverride: true, enabled: false },
      );
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValue(new Error('sync failure'));
      const { result } = await channels.updateRouteChannels([{ id: 101, enabled: false }, { id: 103, priority: 4 }]);
      expect(result.summary).toMatchObject({ updated: 2, syncFailed: 2 });
      expect(await routeChannels(20)).toMatchObject([{ id: 105, manualOverride: true, enabled: false }]);
      expect(await routeChannels(50)).toMatchObject([{ id: 104 }]);
    });

    it('preserves deletions through a failed sync and clears the exclusion when the model is created again', async () => {
      await seed();
      await db.insert(s.accountTokens).values({ id: 9, accountId: 1, name: 'test', token: 'example' }).run();
      await db.insert(s.tokenModelAvailability).values({ tokenId: 9, modelName: 'model-a', available: true }).run();
      vi.spyOn(sync, 'rebuildAutomaticRouteChannelsByModelPattern').mockRejectedValueOnce(new Error('sync failure'));
      const saved = await routes.deleteRoute(10);
      expect(saved.result.items[0]).toMatchObject({ write: 'updated', sync: 'failed' });
      expect(await readRoute(10)).toBeUndefined();
      expect(await readRoute(30)).toMatchObject(cleared);
      expect(await routeChannels(20)).toEqual([]);
      await routes.retryRouteChannelSync(saved.retryRouteIds);
      expect(await routeChannels(20)).toEqual([]);
      const created = await routes.createRoute({ modelPattern: 'model-a' });
      expect(await routeChannels(created.result.items[0].id)).toMatchObject([{ tokenId: 9 }]);
      expect(await routeChannels(20)).toMatchObject([{ tokenId: 9 }]);
    });
  });
}
