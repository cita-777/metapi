import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BatchResult } from '../../shared/batchWrite.js';

// 在驱动执行完语句、事务尚未提交时注入异常。查询、行锁、提交和回滚均使用实际数据库。
let afterSql: ((sql: string) => void) | undefined;
function observe<T extends unknown[], R>(execute: (sql: string, ...args: T) => Promise<R>) {
  return async (sql: string, ...args: T) => {
    const result = await execute(sql, ...args);
    afterSql?.(sql.replace(/["`]/g, '').toLowerCase());
    return result;
  };
}
vi.mock(import('drizzle-orm/sqlite-proxy'), async (original) => {
  const driver = await original();
  return { ...driver, drizzle: (query, config) => driver.drizzle(observe(query), config) };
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

for (const [dialect, url] of [
  ['sqlite', ''],
  ['mysql', process.env.DB_PARITY_MYSQL_URL],
  ['postgres', process.env.DB_PARITY_POSTGRES_URL],
] as const) {
  describe.skipIf(dialect !== 'sqlite' && !url)(dialect + ' route and channel writes', () => {
    let db: Awaited<ReturnType<typeof migrateTestDb>>['db'];
    let s: Awaited<ReturnType<typeof migrateTestDb>>['schema'];
    let routes: typeof import('./routeWriteService.js');
    let channels: typeof import('./routeChannelWriteService.js');
    let router: typeof import('./tokenRouter.js');
    let sync: typeof import('./patternRouteChannelSyncService.js');

    beforeAll(async () => {
      const database = await migrateTestDb();
      if (dialect !== 'sqlite') await database.switchRuntimeDatabase(dialect, url!);
      ({ db, schema: s } = database);
      routes = await import('./routeWriteService.js');
      channels = await import('./routeChannelWriteService.js');
      router = await import('./tokenRouter.js');
      sync = await import('./patternRouteChannelSyncService.js');
    });

    beforeEach(async () => {
      router.invalidateTokenRouterCache();
      for (const table of [s.tokenRoutes, s.sites, s.settings]) await db.delete(table).run();
    });
    afterEach(() => {
      afterSql = undefined;
      vi.restoreAllMocks();
    });

    const readRoute = (id: number) => db.select().from(s.tokenRoutes).where(eq(s.tokenRoutes.id, id)).get();
    const readChannel = (id: number) => db.select().from(s.routeChannels).where(eq(s.routeChannels.id, id)).get();
    const routeChannels = (id: number) => db.select().from(s.routeChannels).where(eq(s.routeChannels.routeId, id)).all();

    async function seed() {
      await db.insert(s.sites).values({ id: 1, name: 'local', platform: 'new-api', url: 'http://127.0.0.1' }).run();
      await db.insert(s.accounts).values({ id: 1, siteId: 1, accessToken: 'test', apiToken: 'test-api' }).run();
      await db.insert(s.tokenRoutes).values([
        { id: 10, modelPattern: 'model-a', modelMapping: '{"model-a":"custom"}', ...snapshot },
        { id: 20, modelPattern: 'model-*', displayName: 'wildcard', ...snapshot },
        { id: 30, modelPattern: 'group', displayName: 'group', routeMode: 'explicit_group', ...snapshot },
        { id: 40, modelPattern: 'model-b', enabled: false, ...snapshot },
        { id: 50, modelPattern: 'other-*', ...snapshot },
      ]).run();
      await db.insert(s.routeGroupSources).values({ groupRouteId: 30, sourceRouteId: 10 }).run();
      await db.insert(s.routeChannels).values([
        { id: 101, routeId: 10, accountId: 1, sourceModel: 'custom', manualOverride: true, priority: 3 },
        { id: 102, routeId: 20, accountId: 1, sourceModel: 'custom', manualOverride: false },
      ]).run();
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
      const { result, retryRouteIds } = kind === 'route'
        ? await routes.setRoutesEnabled([10], false)
        : await channels.updateRouteChannel(101, { enabled: false });
      expect(selected).toEqual([null, null, null]);
      expect(result.items).toEqual([{
        id: kind === 'route' ? 10 : 101, write: 'updated', sync: 'failed', syncReason: 'channelSyncFailed',
      }]);
      expect(retryRouteIds).toEqual([20]);
      expect(kind === 'route' ? await readRoute(10) : await readChannel(101)).toMatchObject({ enabled: false });
      for (const id of [10, 20, 30]) expect(await readRoute(id)).toMatchObject(cleared);
      expect(primaryWrites).toBe(1);
      const retry: BatchResult = await routes.retryRouteChannelSync(retryRouteIds);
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

    it('skips stale writes, preserves the first duplicate and serializes concurrent edits', async () => {
      await seed();
      const { result } = await channels.updateRouteChannels([
        { id: 101, priority: 2, sortOrder: 5 }, { id: 777, priority: 3 }, { id: 101, priority: 9 },
      ]);
      expect(result.items.map(({ write }) => write)).toEqual(['updated', 'failed']);
      expect(await readChannel(101)).toMatchObject({ priority: 2, sortOrder: 5, manualOverride: true });
      const repeated = await channels.updateRouteChannel(101, { priority: 2 });
      expect(repeated.result.items[0].write).toBe('unchanged');
      const expected = (await readRoute(10)).updatedAt;
      const saves = await Promise.all([
        routes.updateRoute(10, { displayName: 'first' }, expected),
        routes.updateRoute(10, { displayName: 'late' }, expected),
      ]);
      expect(saves.map((save) => save.result.items[0].write)).toEqual(['updated', 'failed']);
      expect(await readRoute(10)).toMatchObject({ displayName: 'first' });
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

    it('rolls back a failed derived replacement independently and reports only the affected source', async () => {
      await seed();
      await db.insert(s.tokenRoutes).values({ id: 60, modelPattern: 'other-a', ...snapshot }).run();
      await db.insert(s.routeChannels).values({ id: 103, accountId: 1, routeId: 60, sourceModel: 'other-a' }).run();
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
      await db.insert(s.routeChannels).values([
        { id: 103, routeId: 60, accountId: 1, sourceModel: 'custom' },
        { id: 104, routeId: 50, accountId: 1, sourceModel: 'custom' },
        { id: 105, routeId: 20, accountId: 1, sourceModel: 'custom', manualOverride: true, enabled: false },
      ]).run();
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
