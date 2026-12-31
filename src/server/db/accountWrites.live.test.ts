import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import type { RemoteCallback } from 'drizzle-orm/mysql-proxy';
import { afterEach, assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

// 只控制两条连接执行 SQL 的先后顺序，查询结果、行锁和事务都由真实数据库提供。
let beforeQuery: ((sql: string) => Promise<void>) | undefined;
let afterQuery: ((sql: string) => Promise<void>) | undefined;
function observe(query: RemoteCallback): RemoteCallback {
  return async (sql, ...args) => {
    await beforeQuery?.(sql);
    const result = await query(sql, ...args);
    await afterQuery?.(sql);
    return result;
  };
}

vi.mock(import('drizzle-orm/mysql-proxy'), async (original) => {
  const driver = await original();
  return { ...driver, drizzle: (query, config) => driver.drizzle(observe(query), config) };
});
vi.mock(import('drizzle-orm/pg-proxy'), async (original) => {
  const driver = await original();
  return { ...driver, drizzle: (query, config, dialect) => driver.drizzle(observe(query), config, dialect) };
});

for (const [dialect, url] of [
  ['sqlite', undefined],
  ['mysql', process.env.DB_PARITY_MYSQL_URL],
  ['postgres', process.env.DB_PARITY_POSTGRES_URL],
] as const) {
  const skip = dialect === 'sqlite' ? process.env.DB_PARITY_SQLITE === 'false' : !url;
  describe.skipIf(skip)(dialect + ' 账号写入与快照', () => {
    let database: Awaited<ReturnType<typeof migrateTestDb>>;
    let app: Awaited<ReturnType<typeof createRouteApp>>;
    beforeAll(async () => {
      database = await migrateTestDb();
      if (dialect !== 'sqlite') await database.switchRuntimeDatabase(dialect, url!);
      const { adminHttpRoutes } = await import('../routes/api/adminHttp.js');
      app = await createRouteApp(adminHttpRoutes);
    });
    beforeEach(async () => {
      const { db, schema: s } = database;
      for (const table of [s.resourceIdentityOperations, s.tokenRoutes, s.sites]) await db.delete(table).run();
      await db.insert(s.sites).values([
        { id: 1, name: 'source', platform: 'openrouter', url: 'https://source.example.org' },
        { id: 2, name: 'target', platform: 'openai', url: 'https://target.example.org' },
      ]).run();
      await db.insert(s.accounts).values({ id: 1, siteId: 1, accessToken: 'example-management' }).run();
    });
    afterEach(() => {
      beforeQuery = afterQuery = undefined;
      vi.restoreAllMocks();
    });

    it('站点探测首次禁用和再次禁用都能完成，重复写入保留原记录', async () => {
      const { db, schema: s } = database;
      const probe = await import('../services/runtimeModelProbe.js');
      vi.spyOn(probe, 'probeRuntimeModel').mockResolvedValue({ status: 'unsupported', latencyMs: 7, reason: 'unknown model' });
      const rebuilt = vi.spyOn(await import('../services/tokenRouter.js'), 'invalidateTokenRouterCache');
      await db.insert(s.modelAvailability).values({ accountId: 1, modelName: 'redirect-test', available: true }).run();
      async function probeAndDisable() {
        rebuilt.mockClear();
        const response = await app.inject({
          method: 'POST', url: '/api/sites/1/probes/stream',
          payload: { siteScope: 'ordinary', scope: 'single', accountId: 1, modelName: 'redirect-test' },
        });
        expect(response.statusCode).toBe(200);
        expect(response.headers['content-type']).toContain('text/event-stream');
        expect(response.body.match(/^event: .+$/gm)).toEqual(['event: start', 'event: model', 'event: action', 'event: complete']);
        expect(await db.select().from(s.modelAvailability).get()).toMatchObject({ available: false });
        // 探测提交后异步重建路由，等它读完本次的库再刷新模型。
        await vi.waitFor(() => expect(rebuilt).toHaveBeenCalled());
      }

      await probeAndDisable();
      const original = await db.select().from(s.siteDisabledModels).get();
      expect(original).toMatchObject({ siteId: 1, modelName: 'redirect-test' });
      await db.update(s.modelAvailability).set({ available: true }).run();
      await probeAndDisable();
      expect(await db.select().from(s.siteDisabledModels).all()).toEqual([original]);
    });

    it('禁用名单写入违反外键时抛错，同一事务的模型可用状态也回滚', async () => {
      const { db, schema: s } = database;
      const { disableProbedModels } = await import('../services/modelAvailabilityWrites.js');
      await db.insert(s.modelAvailability).values({ accountId: 1, modelName: 'probe', available: true, checkedAt: null }).run();
      const missingSiteId = 3;
      await expect(db.transaction((tx: typeof db) =>
        disableProbedModels(tx, 1, missingSiteId, ['probe'], new Date().toISOString()))).rejects.toThrow();
      expect(await db.select().from(s.modelAvailability).get()).toMatchObject({ available: true, checkedAt: null });
      expect(await db.select().from(s.siteDisabledModels).all()).toEqual([]);
    });

    async function prepareRefreshProbe(platform: 'openai' | 'codex', models: string[], enabled = true) {
      const { db, schema: s } = database;
      await db.update(s.sites).set({
        platform, url: 'http://127.0.0.1', postRefreshProbeEnabled: enabled, postRefreshProbeScope: 'all',
      }).where(eq(s.sites.id, 1)).run();
      if (platform === 'codex') {
        await db.update(s.accounts).set({ oauthProvider: platform, oauthAccountKey: 'fixture' }).run();
        vi.spyOn(await import('../services/platformDiscoveryRegistry.js'), 'discoverCodexModelsFromCloud').mockResolvedValue(models);
      } else {
        await db.update(s.accounts).set({ apiToken: 'fixture', accessToken: '' }).run();
        const { getAdapter } = await import('../services/platforms/index.js');
        vi.spyOn(getAdapter(platform)!, 'getModels').mockResolvedValue(models);
      }
      return vi.spyOn(await import('../services/runtimeModelProbe.js'), 'probeRuntimeModel');
    }

    it.each(['openai', 'codex'] as const)('%s 刷新后按上游拼写探测，按本轮选中的手动模型名禁用', async (platform) => {
      const { db, schema: s } = database;
      const { refreshModelsForAccount, runCodexPostRefreshProbe } = await import('../services/modelService.js');
      const probe = await prepareRefreshProbe(platform, ['other', 'vendor/model']);
      probe.mockImplementation(async ({ modelName }) => ({
        status: modelName === 'other' ? 'supported' : 'unsupported', latencyMs: 7, reason: 'fixture',
      }));
      const rebuilt = vi.spyOn(await import('../services/tokenRouter.js'), 'invalidateTokenRouterCache');
      const manual = { accountId: 1, modelName: 'Vendor/Model', available: false, isManual: true, latencyMs: 33 };
      await db.insert(s.modelAvailability).values(manual).run();
      const original = await db.select().from(s.modelAvailability).get();
      assert.isDefined(original);
      const account = () => db.select().from(s.accounts).get();
      const deferred = platform === 'codex';
      const beforeRefresh = await account();
      assert.isDefined(beforeRefresh);
      const result = await refreshModelsForAccount(1, { skipPostRefreshProbe: deferred });
      expect(result.status).toBe('success');
      if (result.status !== 'success') return;
      let postProbe = result.postProbeResult;
      if (deferred) {
        expect(probe).not.toHaveBeenCalled();
        const site = await db.select().from(s.sites).where(eq(s.sites.id, 1)).get();
        assert.isDefined(site);
        // 导入保存时尚无发现列表，旧设置也不能改变本轮的范围、顺序和延迟判定。
        postProbe = await runCodexPostRefreshProbe(beforeRefresh, {
          ...site, postRefreshProbeScope: 'single', postRefreshProbeLatencyThresholdMs: 5,
        }, result.catalogGeneration);
      }
      expect(probe.mock.calls.map(([input]) => input.modelName)).toEqual(['other', 'vendor/model']);
      expect(postProbe).toMatchObject({ scope: 'all', probed: 2, unsupported: 1 });
      await vi.waitFor(() => expect(rebuilt).toHaveBeenCalled());
      expect(await db.select().from(s.modelAvailability).orderBy(s.modelAvailability.id).all()).toMatchObject([
        { ...manual, id: original.id }, { modelName: 'other', available: true, isManual: false },
      ]);
      expect(await db.select().from(s.siteDisabledModels).all()).toMatchObject([{ siteId: 1, modelName: 'Vendor/Model' }]);
      const refreshed = await account();
      assert(typeof refreshed?.extraConfig === 'string');
      expect(JSON.parse(refreshed.extraConfig).runtimeHealth).toMatchObject({
        state: 'unhealthy', source: 'post-refresh-probe', reason: expect.stringContaining('Vendor/Model'),
      });
    });

    it.each([
      { change: '全部改为单个', wasEnabled: true, settings: { postRefreshProbeScope: 'single' }, target: 'first' },
      {
        change: '开启探测并指定第二个模型和延迟阈值', wasEnabled: false,
        settings: {
          postRefreshProbeEnabled: true, postRefreshProbeScope: 'single',
          postRefreshProbeModel: 'SECOND', postRefreshProbeLatencyThresholdMs: 5,
        },
        target: 'second',
      },
      { change: '关闭探测', wasEnabled: true, settings: { postRefreshProbeEnabled: false }, target: undefined },
    ])('Codex 导入期间$change，激活后只执行本轮目录的探测计划一次', async ({ wasEnabled, settings, target }) => {
      const { db, schema: s } = database;
      const { refreshModelsForAccount, runCodexPostRefreshProbe } = await import('../services/modelService.js');
      const probe = await prepareRefreshProbe('codex', ['first', 'second'], wasEnabled);
      probe.mockImplementation(async ({ modelName }) => ({
        status: modelName === 'first' ? 'unsupported' : 'supported', latencyMs: 7, reason: 'fixture',
      }));
      const rebuilt = vi.spyOn(await import('../services/tokenRouter.js'), 'invalidateTokenRouterCache');
      const site = eq(s.sites.id, 1);
      const persistedSite = await db.select().from(s.sites).where(site).get();
      await db.update(s.sites).set(settings).where(site).run();
      const result = await refreshModelsForAccount(1, { skipPostRefreshProbe: true });
      expect(result.status).toBe('success');
      if (result.status !== 'success') return;
      const account = await db.select().from(s.accounts).get();
      assert.isDefined(account);
      assert.isDefined(persistedSite);
      const run = () => runCodexPostRefreshProbe(account, persistedSite, result.catalogGeneration);
      const postProbe = await run();
      expect(await run()).toBeUndefined();
      expect(probe.mock.calls.map(([input]) => input.modelName)).toEqual(target ? [target] : []);
      expect(await db.select().from(s.siteDisabledModels).all()).toMatchObject(target ? [{ siteId: 1, modelName: target }] : []);
      expect(await db.select().from(s.modelAvailability).orderBy(s.modelAvailability.modelName).all()).toMatchObject([
        { modelName: 'first', available: target !== 'first' }, { modelName: 'second', available: target !== 'second' },
      ]);
      if (target) {
        expect(postProbe).toMatchObject({
          scope: 'single', probed: 1, unsupported: 1, details: [{ modelName: target, status: 'unsupported' }],
        });
        await vi.waitFor(() => expect(rebuilt).toHaveBeenCalled());
      } else {
        expect(postProbe).toBeUndefined();
      }
    });

    it.each(['改名', '删除后同名重建'])('刷新后探测期间手动模型被%s，丢弃整批旧结果', async (change) => {
      const { db, schema: s } = database;
      const { refreshModelsForAccount } = await import('../services/modelService.js');
      const probe = await prepareRefreshProbe('openai', ['other', 'vendor/model']);
      const manual = { accountId: 1, modelName: 'Vendor/Model', available: true, isManual: true, checkedAt: null };
      await db.insert(s.modelAvailability).values(manual).run();
      probe.mockImplementation(async ({ modelName }) => {
        if (modelName === 'vendor/model') {
          const target = eq(s.modelAvailability.isManual, true);
          if (change === '改名') {
            await db.update(s.modelAvailability).set({ modelName, checkedAt: null }).where(target).run();
          } else {
            await db.delete(s.modelAvailability).where(target).run();
            await db.insert(s.modelAvailability).values(manual).run();
          }
        }
        return { status: 'unsupported', latencyMs: 7, reason: 'fixture' };
      });
      expect(await refreshModelsForAccount(1)).toMatchObject({ status: 'success', postProbeResult: undefined });
      expect(probe).toHaveBeenCalledTimes(2);
      expect(await db.select().from(s.modelAvailability).where(eq(s.modelAvailability.isManual, true)).get())
        .toMatchObject({ ...manual, modelName: change === '改名' ? 'vendor/model' : manual.modelName });
      expect(await db.select().from(s.modelAvailability).where(eq(s.modelAvailability.isManual, false)).get())
        .toMatchObject({ modelName: 'other', available: true });
      expect(await db.select().from(s.siteDisabledModels).all()).toEqual([]);
      const saved = await db.select().from(s.accounts).get();
      assert(typeof saved?.extraConfig === 'string');
      expect(JSON.parse(saved.extraConfig).runtimeHealth).toMatchObject({ state: 'healthy', source: 'model-discovery' });
    });

    it('一批恢复记录内遇到重复模型时保留首次写入的值，后续模型继续写入', async () => {
      const { db, schema: s } = database;
      const { restoreAutomaticModelAvailability } = await import('../services/modelAvailabilityWrites.js');
      const first = {
        id: 1, accountId: 1, modelName: 'first', available: true, isManual: false, latencyMs: 7, checkedAt: null,
      };
      await db.transaction((tx: typeof db) => restoreAutomaticModelAvailability(tx, 1, [
        first, { ...first, id: 2, available: false }, { ...first, id: 3, modelName: 'last' },
      ]));
      expect(await db.select().from(s.modelAvailability).orderBy(s.modelAvailability.modelName).all()).toMatchObject([
        { modelName: 'first', available: true }, { modelName: 'last', available: true },
      ]);
    });

    const prefix = 'x'.repeat(191);
    const differentNames = [
      ['前 191 个字符相同', prefix + 'a', prefix + 'b'],
      ['仅大小写不同', 'Vendor/Model', 'vendor/model'],
    ] as const;
    it.each(differentNames)('站点探测遇到%s的已禁用模型，要么准确禁用整批，要么报错回滚', async (_, existing, requested) => {
      const { db, schema: s } = database;
      const probe = await import('../services/runtimeModelProbe.js');
      vi.spyOn(probe, 'probeRuntimeModel').mockResolvedValue({ status: 'unsupported', latencyMs: 7, reason: 'unknown model' });
      const rebuilt = vi.spyOn(await import('../services/tokenRouter.js'), 'invalidateTokenRouterCache');
      await db.insert(s.modelAvailability).values(['other', requested].map((modelName) => ({
        accountId: 1, modelName, available: true, checkedAt: null,
      }))).run();
      await db.insert(s.siteDisabledModels).values([{ siteId: 1, modelName: existing }, { siteId: 2, modelName: requested }]).run();
      const models = () => db.select().from(s.modelAvailability).orderBy(s.modelAvailability.id).all();
      const disabled = () => db.select().from(s.siteDisabledModels).orderBy(s.siteDisabledModels.id).all();
      const before = { models: await models(), disabled: await disabled() };

      const response = await app.inject({
        method: 'POST', url: '/api/sites/1/probes/stream',
        payload: { siteScope: 'ordinary', scope: 'all' },
      });
      expect(response.statusCode).toBe(200);
      expect(response.headers['content-type']).toContain('text/event-stream');
      const events = response.body.match(/^event: .+$/gm);
      if (dialect === 'mysql') {
        expect(events).toEqual(['event: start', 'event: model', 'event: model', 'event: error']);
        const error = response.body.split('event: error')[1];
        expect(JSON.parse(error.trim().replace(/^data: /, ''))).toEqual({
          type: 'error', code: 'PROBE_FAILED', message: '未收到测试结果，请先核对禁用模型',
        });
        expect(error).not.toContain(requested);
        expect({ models: await models(), disabled: await disabled() }).toEqual(before);
      } else {
        await vi.waitFor(() => expect(rebuilt).toHaveBeenCalled());
        expect(events?.slice(-3)).toEqual(['event: action', 'event: action', 'event: complete']);
        expect(await models()).toMatchObject([{ available: false }, { available: false }]);
        expect(await disabled()).toEqual(expect.arrayContaining([
          ...before.disabled,
          expect.objectContaining({ siteId: 1, modelName: 'other' }), expect.objectContaining({ siteId: 1, modelName: requested }),
        ]));
      }
    });

    if (dialect === 'mysql') {
      it('设置首次写入与旧快照交错时按提交值更新同一行', async () => {
        const { db, schema: { settings } } = database;
        const { upsertSetting } = await import('./upsertSetting.js');
        const key = randomUUID();
        const read = (tx: typeof db) => tx.select().from(settings).where(eq(settings.key, key)).all();
        await db.transaction(async tx => {
          expect(await read(tx)).toEqual([]);
          await upsertSetting(key, 'first');
          await upsertSetting(key, 'second', tx);
        });
        expect(await read(db)).toEqual([{ key, value: JSON.stringify('second') }]);
      });

      it('事务读过旧快照后，保留另一连接刚禁用的同名模型并继续禁用其余模型', async () => {
        const { db, schema: s } = database;
        const { disableProbedModels } = await import('../services/modelAvailabilityWrites.js');
        const names = ['first', 'other'];
        const original = { siteId: 1, modelName: 'first', createdAt: '2026-01-01 00:00:00' };
        await db.insert(s.modelAvailability).values(names.map((modelName) => ({ accountId: 1, modelName, available: true }))).run();
        await db.transaction(async (tx: typeof db) => {
          expect(await tx.select().from(s.siteDisabledModels).all()).toEqual([]);
          await db.insert(s.siteDisabledModels).values(original).run();
          await disableProbedModels(tx, 1, 1, names, new Date().toISOString());
        });
        expect(await db.select().from(s.siteDisabledModels).orderBy(s.siteDisabledModels.id).all()).toMatchObject([
          original, { siteId: 1, modelName: 'other' },
        ]);
        expect(await db.select().from(s.modelAvailability).all()).toMatchObject([{ available: false }, { available: false }]);
      });

      it.each(differentNames)('探测后模型被替换，不能按旧快照误改%s的手动模型', async (_, replacement, requested) => {
        const { db, schema: s } = database;
        const { disableProbedModels } = await import('../services/modelAvailabilityWrites.js');
        await db.insert(s.modelAvailability).values({ accountId: 1, modelName: requested, available: true, checkedAt: null }).run();
        await expect(db.transaction(async (tx: typeof db) => {
          const model = await tx.select().from(s.modelAvailability).get();
          assert.isDefined(model);
          await db.update(s.modelAvailability).set({ modelName: replacement, isManual: true }).run();
          await disableProbedModels(tx, 1, 1, [model.modelName], new Date().toISOString());
        })).rejects.toThrow('模型名称不匹配');
        expect(await db.select().from(s.modelAvailability).get()).toMatchObject({
          modelName: replacement, isManual: true, available: true, checkedAt: null,
        });
        expect(await db.select().from(s.siteDisabledModels).all()).toEqual([]);
      });

      it.each([
        ['与手动模型前 191 个字符相同', prefix + 'a', prefix + 'b', true],
        ['与手动模型仅大小写不同', 'Vendor/Model', 'vendor/model', true],
        ['同批模型前 191 个字符相同', prefix + 'a', prefix + 'b', false],
        ['同批模型仅大小写不同', 'Vendor/Model', 'vendor/model', false],
      ] as const)('恢复时%s，回滚整批插入和之前的删除', async (_, existing, requested, manual) => {
        const { db, schema: s } = database;
        const { restoreAutomaticModelAvailability } = await import('../services/modelAvailabilityWrites.js');
        await db.insert(s.accounts).values({ id: 2, siteId: 2, accessToken: 'other-account' }).run();
        await db.insert(s.modelAvailability).values([
          { accountId: 1, modelName: 'current', available: true },
          { accountId: 2, modelName: requested, available: true },
        ]).run();
        if (manual) await db.insert(s.modelAvailability).values({
          accountId: 1, modelName: existing, isManual: true, available: false, checkedAt: null,
        }).run();
        const models = () => db.select().from(s.modelAvailability).orderBy(s.modelAvailability.id).all();
        const before = await models();
        const names = manual ? ['other', requested] : [existing, 'other', requested];
        const previous = names.map((modelName, id) => ({
          id, accountId: 1, modelName, available: true, isManual: false, latencyMs: 7, checkedAt: null,
        }));
        await expect(db.transaction((tx: typeof db) => restoreAutomaticModelAvailability(tx, 1, previous)))
          .rejects.toThrow('模型名称不匹配');
        expect(await models()).toEqual(before);
      });
    }

    it.each(['模型刷新', 'OAuth 重绑'])('%s失败后保留期间新增的同名手动模型，批量恢复其他模型', async (operation) => {
      const { db, schema: s } = database;
      const { getOAuthProviderDefinition } = await import('../services/oauth/providers.js');
      const provider = getOAuthProviderDefinition('claude')!;
      await db.update(s.sites).set(provider.site).where(eq(s.sites.id, 1)).run();
      await db.update(s.accounts).set({ oauthProvider: 'claude', oauthAccountKey: 'fixture-account' }).run();
      await db.insert(s.modelAvailability).values([
        { accountId: 1, modelName: 'conflict', available: true, latencyMs: 10 },
        { accountId: 1, modelName: 'other', available: true, latencyMs: 20 },
      ]).run();
      const manual = { accountId: 1, modelName: 'conflict', isManual: true, available: false, latencyMs: 30, checkedAt: null };
      const discovery = await import('../services/platformDiscoveryRegistry.js');
      vi.spyOn(discovery, 'discoverClaudeModelsFromCloud').mockImplementation(async () => {
        await db.insert(s.modelAvailability).values(manual).run();
        return [];
      });

      if (operation === 'OAuth 重绑') {
        vi.spyOn(provider, 'buildAuthorizationUrl').mockImplementation(async ({ state }) =>
          `http://127.0.0.1/authorize?state=${encodeURIComponent(state)}`);
        vi.spyOn(provider, 'exchangeAuthorizationCode').mockResolvedValue({ accountId: 'fixture-account', accessToken: 'replacement' });
        const oauth = await import('../services/oauth/service.js');
        const { authorizationUrl } = await oauth.startOauthRebind(1, { expectedIdentityRevision: 1 });
        const state = new URL(authorizationUrl).searchParams.get('state')!;
        await expect(oauth.handleOauthCallback({ provider: 'claude', state, code: 'fixture' })).rejects.toThrow('OAuth 授权失败');
        expect(await db.select().from(s.accounts).get()).toMatchObject({
          identityRevision: 3, status: 'active', accessToken: 'example-management',
        });
      } else {
        const { refreshModelsForAccount } = await import('../services/modelService.js');
        expect(await refreshModelsForAccount(1, { allowInactive: true })).toMatchObject({ status: 'failed' });
      }
      expect(await db.select().from(s.modelAvailability).orderBy(s.modelAvailability.modelName).all()).toMatchObject([
        manual, { accountId: 1, modelName: 'other', isManual: false, available: true, latencyMs: 20 },
      ]);
    });

    // 以下用例需要两条独立连接并发读写。
    if (dialect === 'sqlite') return;

    it('迁入空站点时先锁住站点，并发切换管理 Key 类型被拒绝', async () => {
      const { db, schema: s } = database;
      const { commitVerifiedAccountIdentity } = await import('../services/accountIdentityService.js');
      const { updateSiteConfiguration } = await import('../services/siteConfigurationService.js');
      const source = await db.select().from(s.accounts).get();
      const target = await db.select().from(s.sites).where(eq(s.sites.id, 2)).get();
      assert.isDefined(source);
      assert.isDefined(target);
      const lockAttempt = Promise.withResolvers<void>();
      let change: ReturnType<typeof updateSiteConfiguration> | undefined;
      let unlocked: boolean | undefined;
      afterQuery = async (sql) => {
        if (!/from .sites. /i.test(sql)) return;
        afterQuery = undefined;
        // 在迁入方读完站点、尚未写账号时，从另一条连接检查锁并发起站点变更。
        unlocked = await db.transaction(async (tx) => {
          const query = tx.select({ id: s.sites.id }).from(s.sites).where(eq(s.sites.id, 2));
          // 公共类型以 SQLite 为准，只有这两个外部驱动支持 SKIP LOCKED。
          assert('for' in query && typeof query.for === 'function');
          return Boolean(await query.for('update', { skipLocked: true }).get());
        });
        beforeQuery = async (statement) => {
          if (/from .sites. .*for update/i.test(statement)) lockAttempt.resolve();
        };
        change = updateSiteConfiguration(2, { platform: 'openrouter' });
        await (unlocked ? change : Promise.race([lockAttempt.promise, change]));
      };
      await commitVerifiedAccountIdentity(source, target, {
        expectedRevision: 1, operationKey: randomUUID(), credentialMode: 'apikey',
        accessToken: '', apiToken: 'example-model', username: null,
      });
      expect(await change).toMatchObject({ success: false, reason: 'conflict' });
      expect(unlocked).toBe(false);
      expect(await db.select().from(s.accounts).get()).toMatchObject({ siteId: 2 });
      expect(await db.select().from(s.sites).where(eq(s.sites.id, 2)).get()).toMatchObject({ platform: 'openai' });
    });

    it('导出期间提交创建结果，令牌和登记不能跨越两个快照', async () => {
      const { db, schema: s } = database;
      const { exportBackup } = await import('../services/backupService.js');
      const { LEGACY_PAYLOAD_SITES_KEY } = await import('../services/sitePlatformAliases.js');
      const { setLegacyPayloadSites } = await import('../services/payloadRules.js');
      await db.delete(s.settings).where(eq(s.settings.key, LEGACY_PAYLOAD_SITES_KEY)).run();
      setLegacyPayloadSites([]);
      const operation = {
        operationKey: 'model-key:' + randomUUID(), resourceType: 'model-key', resourceId: 1,
        expectedRevision: 1, beforeIdentity: '{}', afterIdentity: '{}', result: JSON.stringify({ submitted: true }),
      };
      await db.insert(s.resourceIdentityOperations).values(operation).run();
      await db.insert(s.tokenRoutes).values({ id: 1, modelPattern: 'vendor/model' }).run();
      const tokensRead = Promise.withResolvers<void>();
      afterQuery = async (sql) => {
        if (/from .account_tokens. /i.test(sql)) tokensRead.resolve();
      };
      beforeQuery = async (sql) => {
        if (!/from .resource_identity_operations./i.test(sql)) return;
        beforeQuery = undefined;
        await tokensRead.promise;
        await db.transaction(async (tx: typeof db) => {
          await tx.update(s.sites).set({ platform: 'new-api' }).where(eq(s.sites.id, 2)).run();
          await tx.insert(s.settings).values({ key: LEGACY_PAYLOAD_SITES_KEY, value: '[2]' }).run();
          await tx.update(s.accounts).set({ apiToken: 'example-model' }).run();
          await tx.insert(s.accountTokens).values({ id: 1, accountId: 1, name: 'example', token: 'example-model', isDefault: true }).run();
          await tx.insert(s.routeChannels).values({ routeId: 1, accountId: 1, tokenId: 1 }).run();
          await tx.update(s.resourceIdentityOperations).set({ result: JSON.stringify({ committed: true, tokenId: 1 }) }).run();
        });
        setLegacyPayloadSites([2]);
      };
      const snapshot = async () => {
        const backup = await exportBackup('accounts');
        if (!('accounts' in backup)) throw new Error('缺少账号备份');
        const { sites, accounts, accountTokens, routeChannels, identityOperations } = backup.accounts;
        return [sites[1].legacyPayloadProtocol, Boolean(accounts[0].apiToken), accountTokens.length, routeChannels.length,
          JSON.parse(identityOperations![0].result)];
      };
      try {
        expect(await snapshot()).toEqual([undefined, false, 0, 0, { submitted: true }]);
        expect(await snapshot()).toEqual(['anyrouter', true, 1, 1, { committed: true, tokenId: 1 }]);
      } finally {
        setLegacyPayloadSites([]);
      }
    });
  });
}
