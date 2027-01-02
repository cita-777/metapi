import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { asc, eq } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');
type BackupServiceModule = typeof import('./backupService.js');
type RouteRefreshWorkflowModule = typeof import('./routeRefreshWorkflow.js');
type SiteRow = DbModule['schema']['sites']['$inferSelect'];
type AccountRow = DbModule['schema']['accounts']['$inferSelect'];
type AccountTokenRow = DbModule['schema']['accountTokens']['$inferSelect'];
type ModelAvailabilityRow = DbModule['schema']['modelAvailability']['$inferSelect'];
type ProxyLogRow = DbModule['schema']['proxyLogs']['$inferSelect'];
type SettingRow = DbModule['schema']['settings']['$inferSelect'];

describe('backupService', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let backupService: BackupServiceModule;
  let routeRefreshWorkflow: RouteRefreshWorkflowModule;
  let queueRefreshSpy: ReturnType<typeof vi.spyOn>;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    routeRefreshWorkflow = await import('./routeRefreshWorkflow.js');
    const serviceModule = await import('./backupService.js');

    backupService = serviceModule;
  });

  beforeEach(async () => {
    queueRefreshSpy?.mockRestore();
    queueRefreshSpy = vi.spyOn(routeRefreshWorkflow, 'queueModelRefreshAndRouteRebuild').mockImplementation(() => ({
      task: {
        id: 'mock-refresh-task',
        revision: 1,
        warning: null,
        firstLogSeq: null,
        lastLogSeq: 0,
        logsTruncated: false,
        type: 'route',
        title: '刷新模型并重建路由',
        status: 'pending',
        message: '',
        error: null,
        result: null,
        dedupeKey: null,
        createdAt: '2026-01-01T00:00:00.000Z',
        updatedAt: '2026-01-01T00:00:00.000Z',
        startedAt: null,
        finishedAt: null,
        expiresAtMs: 0,
        logs: [],
      },
      reused: false,
    }));
    await db.delete(schema.resourceIdentityOperations).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.routeGroupSources).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.insightDayUsage).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.siteAnnouncements).run();
    await db.delete(schema.siteDisabledModels).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    await db.delete(schema.downstreamApiKeys).run();
    await db.delete(schema.proxyFiles).run();
    await db.delete(schema.proxyVideoTasks).run();
    await db.delete(schema.events).run();
    await db.delete(schema.settings).run();
  });

  it('平台转换可重复运行，同址冲突只保留旧标识，旧规则跟随原站点 ID', async () => {
    const { migrateSitePlatformAliases, platformForSearch } = await import('./sitePlatformAliases.js');
    const { projectInsightSource } = await import('./proxyLogQueryService.js');
    const { applyPayloadRules, normalizePayloadRulesConfig } = await import('./payloadRules.js');
    const { loadSiteWithApiEndpoints, updateSiteConfiguration } = await import('./siteConfigurationService.js');
    const url = 'https://shared.example.test';
    const sites = [
      { id: 11, name: 'old', platform: ' AnyRouter ', url: 'https://custom.example.test' },
      { id: 12, name: 'old', platform: 'anyrouter', url },
      { id: 13, name: 'new', platform: 'new-api', url },
    ];
    await db.insert(schema.sites).values(sites).run();
    await db.insert(schema.accounts).values({ id: 11, siteId: 11, accessToken: 'fixture', identityRevision: 7 }).run();
    await db.insert(schema.accountTokens).values({ id: 11, accountId: 11, name: 'fixture', token: 'fixture', accountIdentityRevision: 7 }).run();
    await db.insert(schema.tokenRoutes).values({ id: 11, modelPattern: 'gpt-*' }).run();
    await db.insert(schema.routeChannels).values({ id: 11, accountId: 11, tokenId: 11, routeId: 11 }).run();
    const source = { version: 1, kind: 'site', siteId: 11, platform: 'anyrouter' };
    await db.insert(schema.proxyLogs).values({ accountId: 11, sourceSnapshot: JSON.stringify(source), status: 'success', modelRequested: 'gpt-test' }).run();
    // 外部数据库会规范化 JSON 文本，先确认内容，再逐字比较转换和恢复前后的存储值。
    const log = await db.select({ sourceSnapshot: schema.proxyLogs.sourceSnapshot }).from(schema.proxyLogs).get();
    const sourceSnapshot = log?.sourceSnapshot;
    assert(typeof sourceSnapshot === 'string');
    expect(JSON.parse(sourceSnapshot)).toEqual(source);
    await db.insert(schema.insightDayUsage).values({
      localDay: '2026-01-01', siteIdSnapshot: 11, platformSnapshot: 'anyrouter', model: 'gpt-test',
    }).run();
    const original = await backupService.exportBackup('accounts');
    const rules = normalizePayloadRulesConfig({ override: [
      { models: [{ name: 'gpt-*', protocol: 'AnyRouter' }], params: { legacy: true } },
      { models: [{ name: '*', protocol: 'new-api' }], params: { panel: true } },
    ] });
    const match = (siteId: number) => applyPayloadRules({ siteId, protocol: 'new-api', modelName: 'gpt-test', payload: {}, rules });
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      for (let pass = 0; pass < 2; pass++) {
        await migrateSitePlatformAliases();
        expect(warning).toHaveBeenCalledTimes(pass + 1);
        expect(JSON.stringify(warning.mock.calls)).not.toMatch(/https|fixture/);
        expect(await db.select().from(schema.sites).orderBy(asc(schema.sites.id)).all())
          .toMatchObject([{ ...sites[0], platform: 'new-api' }, sites[1], sites[2]]);
        expect(match(11)).toEqual({ legacy: true, panel: true });
        expect(match(12)).toEqual({ legacy: true, panel: true });
        expect(match(13)).toEqual({ panel: true });
      }
      const filtered = await db.select({ id: schema.sites.id }).from(schema.sites)
        .where(eq(platformForSearch(schema.sites.platform), 'new-api')).orderBy(asc(schema.sites.id)).all();
      expect(filtered).toEqual([{ id: 11 }, { id: 12 }, { id: 13 }]);
      expect(projectInsightSource({ sourceSnapshot, accountId: 11 })).toMatchObject({ siteId: 11, platform: 'new-api' });
      expect(await loadSiteWithApiEndpoints(12)).toMatchObject({ platform: 'new-api' });
      expect(await updateSiteConfiguration(12, { name: 'edited', platform: 'new-api', url }))
        .toMatchObject({ success: true, data: { name: 'edited', platform: 'new-api' } });
      expect(await db.select().from(schema.accounts).all()).toMatchObject([{ id: 11, siteId: 11, identityRevision: 7 }]);
      expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ id: 11, identityStatus: 'active', enabled: true }]);
      expect(await db.select().from(schema.routeChannels).all()).toMatchObject([{ id: 11, accountId: 11, tokenId: 11, routeId: 11 }]);
      expect(await db.select().from(schema.proxyLogs).all()).toMatchObject([{ sourceSnapshot }]);
      expect(await db.select().from(schema.insightDayUsage).all()).toMatchObject([{ platformSnapshot: 'anyrouter' }]);
      await backupService.importBackup(original);
      expect(await db.select().from(schema.proxyLogs).all()).toMatchObject([{ accountId: 11, sourceSnapshot }]);
      const backup = await backupService.exportBackup('accounts');
      await db.delete(schema.settings).run();
      await migrateSitePlatformAliases();
      expect(match(11)).toEqual({ panel: true });
      await backupService.importBackup(backup);
      expect(match(11)).toEqual({ legacy: true, panel: true });
      expect(match(12)).toEqual({ legacy: true, panel: true });
      expect(match(13)).toEqual({ panel: true });
    } finally {
      warning.mockRestore();
    }
  });

  const origin = 'https://panel.example.test';
  const legacy = { platform: 'anyrouter', url: origin };
  const native = { platform: 'new-api', url: origin };
  const migrated = { ...native, legacyPayloadProtocol: 'anyrouter' };
  const pathA = { ...legacy, url: origin + '/a' };
  const pathB = { ...native, url: origin + '/b' };
  const root = { platform: 'sub2api', url: origin };
  const deployment = { ...root, url: origin + '/v1' };
  it.each([
    { label: '同址只恢复旧站', current: [legacy, native], incoming: [legacy], sources: [1] },
    { label: '同址只恢复原生站', current: [legacy, native], incoming: [native], sources: [2] },
    { label: '已转换站恢复转换前备份', current: [legacy], incoming: [legacy], sources: [1] },
    { label: '已转换站恢复同址双站', current: [legacy], incoming: [native, legacy], sources: [null, 1] },
    { label: '无歧义时跨别名恢复', current: [native], incoming: [legacy], sources: [1] },
    { label: '两侧同址双站顺序相反', current: [legacy, native], incoming: [native, legacy], sources: [2, 1] },
    { label: '同址恢复带来源标记的单站', current: [legacy, native], incoming: [migrated], sources: [1] },
    { label: '同域不同路径且尾斜杠不同', current: [pathA, pathB], incoming: [pathB, { ...pathA, url: origin + '/a///' }], sources: [2, 1] },
    { label: '已保存的版本部署路径和根站点互相独立', current: [root, deployment], incoming: [deployment, root], sources: [2, 1] },
    { label: '尾斜杠不影响冲突判断', current: [legacy, native], incoming: [{ ...legacy, url: origin + '/' }, native], sources: [1, 2] },
    { label: '当前库有相同来源无法区分时不关联', current: [native, { ...native, url: origin + '/' }], incoming: [native], sources: [null] },
    { label: '多个相同来源无法区分时不关联', current: [native], incoming: [native, { ...native, url: origin + '/' }], sources: [null, null] },
  ])('备份运行记录按站点对应：$label', async ({ current, incoming, sources }) => {
    const { migrateSitePlatformAliases } = await import('./sitePlatformAliases.js');
    const route = { id: 1, modelPattern: 'fixture', routeMode: 'pattern' };
    await db.insert(schema.tokenRoutes).values(route).run();
    for (const [index, site] of current.entries()) {
      const id = index + 1;
      await db.insert(schema.sites).values({ ...site, id, name: 'fixture' }).run();
      await db.insert(schema.accounts).values({ id, siteId: id, accessToken: 'same', balanceUsed: id }).run();
      await db.insert(schema.routeChannels).values({ id, routeId: 1, accountId: id, successCount: id }).run();
      await db.insert(schema.checkinLogs).values({ id, accountId: id, status: 'success' }).run();
      await db.insert(schema.proxyLogs).values({ id, accountId: id, channelId: id, status: 'success' }).run();
      await db.insert(schema.siteAnnouncements).values({
        siteId: id, platform: site.platform, sourceKey: 'notice', title: String(id), content: 'fixture',
      }).run();
    }
    await migrateSitePlatformAliases();
    // 使用相同凭据和全新的 ID，只有归属正确才能保留每一条记录。
    const sites = incoming.map((site, i) => ({ ...site, id: i + 101, name: 'fixture' }));
    await backupService.importBackup({ timestamp: Date.now(), accounts: {
      sites, accounts: sites.map(({ id }) => ({ id, siteId: id, accessToken: 'same' })),
      accountTokens: [], tokenRoutes: [route], routeChannels: sites.map(({ id }) => ({ id, routeId: 1, accountId: id })),
    } });
    const target = (id: number) => sites[sources.indexOf(id)]?.id ?? null;
    const logs = current.map((_, i) => ({ id: i + 1, accountId: target(i + 1) }));
    expect(await db.select().from(schema.proxyLogs).orderBy(asc(schema.proxyLogs.id)).all())
      .toMatchObject(logs.map((log) => ({ ...log, channelId: log.accountId })));
    expect(await db.select().from(schema.checkinLogs).orderBy(asc(schema.checkinLogs.id)).all())
      .toMatchObject(logs.filter((log) => log.accountId !== null));
    expect(await db.select().from(schema.siteAnnouncements).orderBy(asc(schema.siteAnnouncements.siteId)).all())
      .toMatchObject(sites.flatMap(({ id }, i) => sources[i] ? [{ siteId: id, title: String(sources[i]) }] : []));
    expect(await db.select().from(schema.accounts).orderBy(asc(schema.accounts.id)).all())
      .toMatchObject(sources.map((source) => ({ balanceUsed: source ?? 0 })));
    expect(await db.select().from(schema.routeChannels).orderBy(asc(schema.routeChannels.id)).all())
      .toMatchObject(sources.map((source) => ({ successCount: source ?? 0 })));
  });

  it('旧站点来源和 OpenRouter 创建登记从同一份账号备份恢复，不依赖进程内的规则缓存', async () => {
    const { migrateSitePlatformAliases } = await import('./sitePlatformAliases.js');
    const { isLegacyPayloadSite, setLegacyPayloadSites } = await import('./payloadRules.js');
    await db.insert(schema.sites).values([
      { id: 1, name: 'legacy', ...legacy },
      { id: 2, name: 'model', platform: 'openrouter', url: 'https://example.org/api/v1' },
    ]).run();
    await db.insert(schema.accounts).values([
      { id: 1, siteId: 1, accessToken: 'fixture', balanceUsed: 5 },
      { id: 2, siteId: 2, accessToken: 'example-management', apiToken: 'example-model' },
    ]).run();
    await db.insert(schema.accountTokens).values({ id: 2, accountId: 2, name: 'model', token: 'example-model', isDefault: true }).run();
    await db.insert(schema.resourceIdentityOperations).values({
      operationKey: 'site-model-key:example', resourceType: 'site-model-key', resourceId: 2, expectedRevision: 0,
      beforeIdentity: '{}', afterIdentity: '{}', result: JSON.stringify({ committed: true, tokenId: 2 }),
    }).run();
    await migrateSitePlatformAliases();
    // 模拟另一进程刚更新了登记，本进程用于转发的缓存尚未同步。
    setLegacyPayloadSites([2]);
    try {
      const backup = await backupService.exportBackup('accounts');
      if (!('accounts' in backup)) throw new Error('缺少账号备份');
      const { sites, accounts } = backup.accounts;
      expect(sites.map((site) => site.legacyPayloadProtocol)).toEqual(['anyrouter', undefined]);
      // 恢复时增加一个同址原生站，只有按旧来源匹配才能保留正确的消费记录。
      sites[0].platform = 'anyrouter';
      sites.push({ ...sites[0], id: 3, platform: 'new-api', legacyPayloadProtocol: undefined });
      accounts.push({ ...accounts[0], id: 3, siteId: 3 });
      await backupService.importBackup(backup);
      expect([1, 2, 3].map(isLegacyPayloadSite)).toEqual([true, false, false]);
      const restored = await db.select().from(schema.accounts).orderBy(asc(schema.accounts.id)).all();
      expect(restored.map((row: AccountRow) => row.balanceUsed)).toEqual([5, 0, 0]);
      expect(await db.select().from(schema.accountTokens).get()).toMatchObject({ accountId: 2 });
      expect(await db.select().from(schema.resourceIdentityOperations).all()).toEqual(backup.accounts.identityOperations);
    } finally {
      setLegacyPayloadSites([]);
    }
  });

  it('恢复 OAuth 池配置时按成员身份保留本机统计，不重新启用已经清除的冷却', async () => {
    const { clearRouteCooldown } = await import('./routeCooldownService.js');
    const stale = { successCount: 3, failCount: 4, cooldownUntil: '2099-01-01T00:00:00.000Z' };
    await db.insert(schema.sites).values({ id: 1, name: 'pool', platform: 'codex', url: origin }).run();
    await db.insert(schema.accounts).values([1, 2].map(id => ({
      id, siteId: 1, accessToken: 'session-' + id, oauthProvider: 'codex', oauthAccountKey: 'user-' + id,
    }))).run();
    await db.insert(schema.oauthRouteUnits).values({ id: 7, name: 'pool', siteId: 1, provider: 'codex' }).run();
    await db.insert(schema.oauthRouteUnitMembers).values([1, 2].map(id => ({
      ...stale, id, unitId: 7, accountId: id, sortOrder: id,
    }))).run();
    await db.insert(schema.tokenRoutes).values({ id: 1, modelPattern: 'fixture' }).run();
    await db.insert(schema.routeChannels).values({ ...stale, id: 1, routeId: 1, accountId: 1, oauthRouteUnitId: 7 }).run();
    const backup = await backupService.exportBackup('accounts');
    assert('accounts' in backup);
    const { accounts, routeChannels, oauthRouteUnitMembers } = backup.accounts;
    assert(oauthRouteUnitMembers);
    expect(oauthRouteUnitMembers[0]).not.toHaveProperty('cooldownUntil');
    expect(oauthRouteUnitMembers[0]).not.toHaveProperty('successCount');

    await clearRouteCooldown(1);
    await db.update(schema.oauthRouteUnitMembers).set({ successCount: 11, totalCost: 5 })
      .where(eq(schema.oauthRouteUnitMembers.accountId, 2)).run();
    // 旧版文件带有过期运行状态，另一台机器上的账号 ID 也可能不同。
    for (const row of [...oauthRouteUnitMembers, ...routeChannels]) Object.assign(row, stale);
    for (const account of accounts) account.id = 3 - account.id;
    for (const row of [...oauthRouteUnitMembers, ...routeChannels]) row.accountId = 3 - row.accountId;
    await backupService.importBackup(backup);
    expect(await db.select().from(schema.oauthRouteUnitMembers).orderBy(asc(schema.oauthRouteUnitMembers.sortOrder)).all())
      .toMatchObject([
        { accountId: 2, successCount: 3, failCount: 0, cooldownUntil: null },
        { accountId: 1, successCount: 11, totalCost: 5, failCount: 0, cooldownUntil: null },
      ]);
    expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ accountId: 2, failCount: 0, cooldownUntil: null });
  });

  it('旧备份按账号恢复缺失的 OAuth 路由单元时，管理回执提示重建且不回传备份内容', async () => {
    const { importAdminBackup } = await import('./adminBackupService.js');
    const result = await importAdminBackup({ data: { timestamp: Date.now(), accounts: {
      sites: [{ ...native, id: 1, name: 'fixture' }],
      accounts: [{ id: 1, siteId: 1, accessToken: 'private-backup-value' }],
      accountTokens: [], tokenRoutes: [{ id: 1, modelPattern: 'demo' }],
      routeChannels: [{ id: 1, accountId: 1, routeId: 1, oauthRouteUnitId: 7 }],
    } } });
    expect(await db.select().from(schema.routeChannels).all()).toMatchObject([{ accountId: 1, oauthRouteUnitId: null }]);
    expect(result).toMatchObject({ allImported: true, warningCount: 1, warningCodes: ['recreateOauthRouteUnits'] });
    expect(JSON.stringify(result)).not.toContain('private-backup-value');
  });

  it('OAuth 缺少账号标识时，保留同一授权刷新后的历史，不把账单和冷却转给替换账号', async () => {
    await db.insert(schema.sites).values({ id: 1, name: 'pool', platform: 'claude', url: origin }).run();
    await db.insert(schema.accounts).values({
      id: 1, siteId: 1, accessToken: 'first', oauthProvider: 'claude',
      extraConfig: JSON.stringify({ oauth: { provider: 'claude', refreshToken: 'same-grant' } }),
    }).run();
    await db.insert(schema.oauthRouteUnits).values({ id: 7, name: 'pool', siteId: 1, provider: 'claude' }).run();
    const cooldownUntil = '2099-01-01T00:00:00.000Z';
    await db.insert(schema.oauthRouteUnitMembers).values({ unitId: 7, accountId: 1, cooldownUntil }).run();
    await db.insert(schema.tokenRoutes).values({ id: 1, modelPattern: 'fixture' }).run();
    await db.insert(schema.routeChannels).values({ id: 1, routeId: 1, accountId: 1, oauthRouteUnitId: 7 }).run();
    const backup = await backupService.exportBackup('accounts');
    assert('accounts' in backup);
    await db.update(schema.accounts).set({ accessToken: 'refreshed', balanceUsed: 7 }).run();
    await db.insert(schema.proxyLogs).values({ accountId: 1, channelId: 1, status: 'success', estimatedCost: 7 }).run();
    await backupService.importBackup(backup);
    expect(await db.select().from(schema.proxyLogs).get()).toMatchObject({ accountId: 1, channelId: 1, estimatedCost: 7 });
    expect((await db.select().from(schema.accounts).get())?.balanceUsed).toBe(7);
    expect((await db.select().from(schema.oauthRouteUnitMembers).get())?.cooldownUntil).toBe(cooldownUntil);
    backup.accounts.accounts[0].accessToken = 'second';
    backup.accounts.accounts[0].extraConfig = JSON.stringify({ oauth: { provider: 'claude', refreshToken: 'other-grant' } });
    await backupService.importBackup(backup);
    expect(await db.select().from(schema.proxyLogs).get()).toMatchObject({ accountId: null, channelId: null, estimatedCost: 7 });
    expect((await db.select().from(schema.accounts).get())?.balanceUsed).toBe(0);
    expect((await db.select().from(schema.oauthRouteUnitMembers).get())?.cooldownUntil).toBeNull();
  });

  it('导入带时间戳的旧备份不会给本机未使用的账号和密钥补上活动记录', async () => {
    await db.insert(schema.sites).values({ ...native, id: 1, name: 'site' }).run();
    await db.insert(schema.accounts).values({ id: 1, siteId: 1, accessToken: 'fixture' }).run();
    await db.insert(schema.downstreamApiKeys).values({ name: 'fixture', key: 'fixture' }).run();
    const backup = await backupService.exportBackup('accounts');
    assert('accounts' in backup && backup.accounts.downstreamApiKeys);
    const stale = '2025-01-01T12:00:00.000Z';
    Object.assign(backup.accounts.accounts[0], { lastCheckinAt: stale, lastBalanceRefresh: stale });
    backup.accounts.downstreamApiKeys[0].lastUsedAt = stale;
    await backupService.importBackup(backup);
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ lastCheckinAt: null, lastBalanceRefresh: null });
    expect(await db.select().from(schema.downstreamApiKeys).get()).toMatchObject({ lastUsedAt: null });
  });

  it('账号和路由互换 ID 时，跨页日志只更换归属，保留原始用量和未知值', async () => {
    const sites = [1, 2].map(id => ({ ...native, id, name: 'fixture', url: `${origin}/${id}` }));
    const accounts = sites.map(({ id }) => ({ id, siteId: id, accessToken: 'fixture' }));
    const tokenRoutes = sites.map(({ id }) => ({ id, modelPattern: `fixture-${id}`, routeMode: 'pattern' }));
    const routeChannels = sites.map(({ id }) => ({ id, routeId: id, accountId: id }));
    await db.insert(schema.sites).values(sites).run();
    await db.insert(schema.accounts).values(accounts).run();
    await db.insert(schema.tokenRoutes).values(tokenRoutes).run();
    await db.insert(schema.routeChannels).values(routeChannels).run();
    for (let offset = 0; offset < 1_200; offset += 200) {
      await db.insert(schema.proxyLogs).values(Array.from({ length: 200 }, (_, index) => {
        const id = offset + index + 1;
        const key = id % 2 + 1;
        return { id, accountId: key, routeId: key, channelId: key, totalTokens: id, retryCount: null };
      })).run();
    }
    await db.insert(schema.proxyLogs).values({ id: 2000, accountId: 42, channelId: 42, status: 'failed' }).run();
    const read = () => db.select().from(schema.proxyLogs).orderBy(asc(schema.proxyLogs.id)).all();
    const before = await read();
    const swapped = routeChannels.map(({ id }) => ({ id: 3 - id, routeId: 3 - id, accountId: 3 - id }));
    await backupService.importBackup({ timestamp: Date.now(), accounts: {
      sites, accounts: accounts.map(row => ({ ...row, id: 3 - row.id })), accountTokens: [],
      tokenRoutes: tokenRoutes.map(row => ({ ...row, id: 3 - row.id })), routeChannels: swapped,
    } });
    const after = await read();
    expect(after).toHaveLength(before.length);
    for (const [index, row] of before.entries()) {
      const target = row.id === 2000 ? null : 3 - row.accountId!;
      expect(after[index]).toEqual({ ...row, accountId: target, routeId: target, channelId: target });
    }
  });

  it('同站同凭据连接没有唯一对应时不把历史归给最后一行', async () => {
    const site = { ...native, id: 1, name: 'fixture' };
    await db.insert(schema.sites).values(site).run();
    const account = { id: 1, siteId: 1, accessToken: 'fixture' };
    await db.insert(schema.accounts).values({ ...account, balanceUsed: 7 }).run();
    await db.insert(schema.proxyLogs).values({ accountId: 1, status: 'success' }).run();
    await backupService.importBackup({ timestamp: Date.now(), accounts: {
      sites: [site], accounts: [{ ...account, id: 2 }, { ...account, id: 3 }],
      accountTokens: [], tokenRoutes: [], routeChannels: [],
    } });
    expect(await db.select().from(schema.proxyLogs).all()).toMatchObject([{ accountId: null }]);
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ balanceUsed: 0 }, { balanceUsed: 0 }]);
  });

  it.each(['1.0', '2.1'])('外部备份 %s 保留同域不同基础路径', async (version) => {
    const sites = [{ ...native, url: pathA.url }, pathB, root, deployment];
    const accounts = sites.map(({ platform, url }, i) => ({
      id: String(i + 1), authType: 'access_token', site_type: platform, site_url: url,
      account_info: { id: i + 1, access_token: 'fixture' },
    }));
    await backupService.importBackup({ version, timestamp: Date.now(), accounts: { accounts } });
    expect(await db.select().from(schema.sites).orderBy(asc(schema.sites.id)).all()).toMatchObject(sites);
  });

  it.each(['重启', '备份往返'])('旧规则归属在切换平台后经%s仍保留，仅对 New API 生效', async (mode) => {
    const { migrateSitePlatformAliases } = await import('./sitePlatformAliases.js');
    const { hasLegacyPayloadProtocol, setLegacyPayloadSites } = await import('./payloadRules.js');
    await db.insert(schema.sites).values({ ...legacy, id: 81, name: 'fixture' }).run();
    await migrateSitePlatformAliases();
    await db.update(schema.sites).set({ platform: 'openai' }).run();
    expect(hasLegacyPayloadProtocol({ id: 81, platform: 'openai' })).toBe(false);
    if (mode === '备份往返') {
      const backup = await backupService.exportBackup('accounts');
      setLegacyPayloadSites([]);
      await db.delete(schema.settings).run();
      await backupService.importBackup(backup);
    } else {
      setLegacyPayloadSites([]);
      await migrateSitePlatformAliases();
    }
    const restored = await db.select().from(schema.sites).where(eq(schema.sites.id, 81)).get();
    assert.isDefined(restored);
    expect(restored.platform).toBe('openai');
    expect(hasLegacyPayloadProtocol(restored)).toBe(false);
    await db.update(schema.sites).set({ platform: 'new-api' }).run();
    expect(hasLegacyPayloadProtocol({ id: 81, platform: 'new-api' })).toBe(true);
  });

  it('单删和批量删除同步移除旧规则归属，SQLite 新站点不复用旧 ID', async () => {
    const { migrateSitePlatformAliases, LEGACY_PAYLOAD_SITES_KEY } = await import('./sitePlatformAliases.js');
    const { hasLegacyPayloadProtocol } = await import('./payloadRules.js');
    const { deleteSiteConfiguration, batchUpdateSiteConfigurations } = await import('./siteConfigurationService.js');
    const registry = async () => JSON.parse((await db.select().from(schema.settings)
      .where(eq(schema.settings.key, LEGACY_PAYLOAD_SITES_KEY)).get())?.value ?? '[]');
    await db.insert(schema.sites).values([91, 92, 93].map((id) => ({ id, name: 'fixture', ...legacy, url: origin + '/' + id }))).run();
    await migrateSitePlatformAliases();
    await deleteSiteConfiguration(91);
    expect(await registry()).toEqual([92, 93]);
    await batchUpdateSiteConfigurations([92, 93], 'delete');
    expect(await registry()).toEqual([]);
    for (const id of [91, 92, 93]) expect(hasLegacyPayloadProtocol({ id, platform: 'new-api' })).toBe(false);
    await db.insert(schema.sites).values({ ...native, name: 'fresh' }).run();
    const fresh = await db.select().from(schema.sites).where(eq(schema.sites.name, 'fresh')).get();
    assert.isDefined(fresh);
    if ((await import('../db/index.js')).runtimeDbDialect === 'sqlite') expect(fresh.id).toBeGreaterThan(93);
    expect(hasLegacyPayloadProtocol(fresh)).toBe(false);
  });

  it.each(['anyrouter', 'wong-gongyi'])('原生备份往返转换 %s，保留同址站点与各自连接', async (alias) => {
    const rows = [
      { id: 1, name: 'single', url: 'https://single.example.test', platform: alias },
      { id: 2, name: 'same', url: 'https://same.example.test', platform: alias },
      { id: 3, name: 'canonical', url: 'https://same.example.test', platform: 'new-api' },
    ];
    for (const row of rows) {
      await db.insert(schema.sites).values(row).run();
      await db.insert(schema.accounts).values({
        id: row.id, siteId: row.id, accessToken: 'fixture-' + row.id, identityRevision: 3,
      }).run();
    }
    for (let pass = 0; pass < 2; pass++) {
      const backup = await backupService.exportBackup('accounts');
      expect((await backupService.importBackup(backup)).allImported).toBe(true);
      expect(await db.select().from(schema.sites).orderBy(asc(schema.sites.id)).all())
        .toMatchObject([{ ...rows[0], platform: 'new-api' }, rows[1], rows[2]]);
      expect(await db.select().from(schema.accounts).orderBy(asc(schema.accounts.id)).all())
        .toMatchObject(rows.map(({ id }) => ({ id, siteId: id, accessToken: 'fixture-' + id, identityRevision: 3 })));
    }
  });

  it('All API Hub 同址备份按旧平台保留连接和规则归属', async () => {
    const { hasLegacyPayloadProtocol } = await import('./payloadRules.js');
    const accounts = ['anyrouter', 'new-api'].map((site_type, id) => ({
      authType: 'access_token', site_type, site_url: 'https://shared.example.test', site_name: 'fixture', id: String(id + 1),
      account_info: { id: id + 1, username: 'sample', access_token: 'fixture-' + id },
    }));
    await backupService.importBackup({ version: '2.1', timestamp: Date.now(), accounts: { accounts } });
    const sites = await db.select().from(schema.sites).orderBy(asc(schema.sites.id)).all();
    expect(sites.map(hasLegacyPayloadProtocol)).toEqual([true, false]);
    expect(await db.select().from(schema.accounts).orderBy(asc(schema.accounts.id)).all()).toMatchObject([
      { siteId: sites[0].id, accessToken: 'fixture-0' }, { siteId: sites[1].id, accessToken: 'fixture-1' },
    ]);
  });

  it('exports backup-owned config in v2.1 backups and still roundtrips core connection fields', async () => {
    const now = new Date().toISOString();
    const site = await db.insert(schema.sites).values({
      name: 'roundtrip-site',
      url: 'https://roundtrip.example.com',
      platform: 'new-api',
      externalCheckinUrl: 'https://checkin.roundtrip.example.com',
      proxyUrl: 'http://127.0.0.1:8080',
      useSystemProxy: true,
      customHeaders: JSON.stringify({
        'cf-access-client-id': 'roundtrip-client',
      }),
      customHeadersOverrideRequestHeaders: true,
      preserveOriginalContent: true,
      status: 'active',
      isPinned: true,
      sortOrder: 9,
      apiKey: 'site-api-key',
      createdAt: now,
      updatedAt: now,
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'roundtrip-user',
      accessToken: 'session-token',
      apiToken: 'api-token',
      oauthProvider: 'codex',
      oauthAccountKey: 'roundtrip-account-key',
      oauthProjectId: 'roundtrip-project-id',
      balance: 12.3,
      balanceUsed: 4.5,
      quota: 99.9,
      unitCost: 0.2,
      valueScore: 1.1,
      status: 'active',
      isPinned: true,
      sortOrder: 7,
      checkinEnabled: true,
      extraConfig: JSON.stringify({ platformUserId: 123 }),
      createdAt: now,
      updatedAt: now,
    }).returning().get();

    const accountToken = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-roundtrip-token',
      source: 'manual',
      enabled: true,
      isDefault: true,
      createdAt: now,
      updatedAt: now,
    }).returning().get();

    const sourceRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-source-*',
      displayName: 'gpt-source',
      routeMode: 'pattern',
      enabled: true,
      createdAt: now,
      updatedAt: now,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-*',
      displayName: 'gpt-route',
      displayIcon: 'icon-gpt',
      modelMapping: JSON.stringify({ to: 'gpt-4o-mini' }),
      routeMode: 'explicit_group',
      decisionSnapshot: JSON.stringify({ channelIds: [1, 2] }),
      decisionRefreshedAt: now,
      routingStrategy: 'round_robin',
      enabled: true,
      createdAt: now,
      updatedAt: now,
    }).returning().get();

    await db.insert(schema.routeGroupSources).values({
      groupRouteId: route.id,
      sourceRouteId: sourceRoute.id,
    }).run();

    await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: accountToken.id,
      sourceModel: 'gpt-4o',
      priority: 3,
      weight: 5,
      enabled: true,
      manualOverride: false,
      successCount: 10,
      failCount: 1,
      totalLatencyMs: 2500,
      totalCost: 2.5,
      lastUsedAt: now,
      lastFailAt: now,
      cooldownUntil: now,
    }).run();

    await db.insert(schema.siteDisabledModels).values({
      siteId: site.id,
      modelName: 'gpt-hidden',
      createdAt: now,
    }).run();

    await db.insert(schema.siteApiEndpoints).values({
      siteId: site.id,
      url: 'https://api-roundtrip.example.com',
      enabled: true,
      sortOrder: 0,
      cooldownUntil: null,
      lastSelectedAt: now,
      lastFailedAt: null,
      lastFailureReason: null,
      createdAt: now,
      updatedAt: now,
    }).run();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'gpt-manual',
        available: true,
        isManual: true,
        latencyMs: null,
        checkedAt: now,
      },
      {
        accountId: account.id,
        modelName: 'gpt-discovered',
        available: true,
        isManual: false,
        latencyMs: 42,
        checkedAt: now,
      },
    ]).run();

    await db.insert(schema.downstreamApiKeys).values({
      name: 'Shared Downstream',
      key: 'downstream-roundtrip-key',
      description: 'shared quota',
      groupName: 'team-a',
      tags: '["prod"]',
      enabled: false,
      expiresAt: now,
      maxCost: 100,
      usedCost: 11.5,
      maxRequests: 500,
      usedRequests: 33,
      supportedModels: '["gpt-4o-mini"]',
      allowedRouteIds: `[${route.id}]`,
      siteWeightMultipliers: `{"${site.id}":1.5}`,
      excludedSiteIds: `[${site.id}]`,
      excludedCredentialRefs: JSON.stringify([
        { kind: 'account_token', siteId: site.id, accountId: account.id, tokenId: accountToken.id },
      ]),
      lastUsedAt: now,
      createdAt: now,
      updatedAt: now,
    }).run();

    const exported = await backupService.exportBackup('all');
    assert('accounts' in exported && 'preferences' in exported);
    assert.isDefined(exported.accounts.downstreamApiKeys);
    expect(exported.version).toBe('2.1');
    expect(exported.accounts.siteDisabledModels).toEqual([
      { siteId: site.id, modelName: 'gpt-hidden' },
    ]);
    expect(exported.accounts.siteApiEndpoints).toEqual([
      expect.objectContaining({
        siteId: site.id,
        url: 'https://api-roundtrip.example.com',
        enabled: true,
        sortOrder: 0,
        cooldownUntil: null,
      }),
    ]);
    expect(exported.accounts.manualModels).toEqual([
      { accountId: account.id, modelName: 'gpt-manual' },
    ]);
    expect(exported.accounts.downstreamApiKeys).toEqual([
      expect.objectContaining({
        name: 'Shared Downstream',
        key: 'downstream-roundtrip-key',
        description: 'shared quota',
        groupName: 'team-a',
        tags: '["prod"]',
        enabled: false,
        expiresAt: now,
        maxCost: 100,
        maxRequests: 500,
        supportedModels: '["gpt-4o-mini"]',
        allowedRouteIds: `[${route.id}]`,
        siteWeightMultipliers: `{"${site.id}":1.5}`,
        excludedSiteIds: `[${site.id}]`,
        excludedCredentialRefs: `[{"kind":"account_token","siteId":${site.id},"accountId":${account.id},"tokenId":${accountToken.id}}]`,
      }),
    ]);
    expect(exported.accounts.accounts[0]).not.toHaveProperty('balanceUsed');
    expect(exported.accounts.accounts[0]).not.toHaveProperty('lastCheckinAt');
    expect(exported.accounts.accounts[0]).not.toHaveProperty('lastBalanceRefresh');
    expect(exported.accounts.sites[0].customHeadersOverrideRequestHeaders).toBe(true);
    expect(exported.accounts.sites[0].preserveOriginalContent).toBe(true);
    expect(exported.accounts.routeChannels[0]).not.toHaveProperty('successCount');
    expect(exported.accounts.routeChannels[0]).not.toHaveProperty('lastUsedAt');
    expect(exported.accounts.downstreamApiKeys[0]).not.toHaveProperty('usedCost');
    expect(exported.accounts.downstreamApiKeys[0]).not.toHaveProperty('usedRequests');
    expect(exported.accounts.downstreamApiKeys[0]).not.toHaveProperty('lastUsedAt');

    const { mayHaveOriginalContentSite } = await import('./originalContentSites.js');
    await db.update(schema.sites).set({ preserveOriginalContent: false }).where(eq(schema.sites.id, site.id)).run();
    await vi.waitFor(() => expect(mayHaveOriginalContentSite()).toBe(false));
    const result = await backupService.importBackup(exported);

    expect(mayHaveOriginalContentSite()).toBe(true);
    expect(result.allImported).toBe(true);
    expect(result.sections.accounts).toBe(true);
    expect(result.summary).toBeUndefined();
    expect(result.warnings).toBeUndefined();

    const restoredSite = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
    const restoredAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const restoredRoute = await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, route.id)).get();
    const restoredChannel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.routeId, route.id)).get();
    const restoredDisabledModels = await db.select().from(schema.siteDisabledModels).all();
    const restoredModelAvailability = await db.select().from(schema.modelAvailability).all() as ModelAvailabilityRow[];
    const restoredDownstreamKeys = await db.select().from(schema.downstreamApiKeys).all();

    expect(restoredSite?.proxyUrl).toBe('http://127.0.0.1:8080');
    expect(restoredSite?.externalCheckinUrl).toBe('https://checkin.roundtrip.example.com');
    expect(restoredSite?.useSystemProxy).toBe(true);
    expect(restoredSite?.customHeaders).toBe('{"cf-access-client-id":"roundtrip-client"}');
    expect(restoredSite?.customHeadersOverrideRequestHeaders).toBe(true);
    expect(restoredSite?.preserveOriginalContent).toBe(true);
    expect(restoredSite?.isPinned).toBe(true);
    expect(restoredSite?.sortOrder).toBe(9);

    expect(restoredAccount?.isPinned).toBe(true);
    expect(restoredAccount?.sortOrder).toBe(7);
    expect(restoredAccount?.oauthProvider).toBe('codex');
    expect(restoredAccount?.oauthAccountKey).toBe('roundtrip-account-key');
    expect(restoredAccount?.oauthProjectId).toBe('roundtrip-project-id');

    expect(restoredRoute?.displayName).toBe('gpt-route');
    expect(restoredRoute?.displayIcon).toBe('icon-gpt');
    expect(restoredRoute?.routeMode).toBe('explicit_group');
    expect(restoredRoute?.decisionSnapshot).toBe('{"channelIds":[1,2]}');
    expect(restoredRoute?.decisionRefreshedAt).toBe(now);
    expect(restoredRoute?.routingStrategy).toBe('round_robin');
    const restoredGroupSource = await db.select().from(schema.routeGroupSources).where(eq(schema.routeGroupSources.groupRouteId, route.id)).get();
    expect(restoredGroupSource?.sourceRouteId).toBe(sourceRoute.id);

    expect(restoredChannel?.sourceModel).toBe('gpt-4o');
    expect(restoredDisabledModels).toEqual([
      expect.objectContaining({ siteId: site.id, modelName: 'gpt-hidden' }),
    ]);
    expect(restoredModelAvailability.some((row) => row.modelName === 'gpt-manual' && row.isManual)).toBe(true);
    expect(restoredModelAvailability.some((row) => row.modelName === 'gpt-discovered' && !row.isManual)).toBe(true);
    expect(restoredDownstreamKeys).toEqual([
      expect.objectContaining({
        name: 'Shared Downstream',
        key: 'downstream-roundtrip-key',
        description: 'shared quota',
        groupName: 'team-a',
        tags: '["prod"]',
        enabled: false,
        maxCost: 100,
        usedCost: 11.5,
        maxRequests: 500,
        usedRequests: 33,
        supportedModels: '["gpt-4o-mini"]',
        allowedRouteIds: `[${route.id}]`,
        siteWeightMultipliers: `{"${site.id}":1.5}`,
        excludedSiteIds: `[${site.id}]`,
        excludedCredentialRefs: `[{"kind":"account_token","siteId":${site.id},"accountId":${account.id},"tokenId":${accountToken.id}}]`,
        lastUsedAt: now,
      }),
    ]);
  });

  it('does not export runtime database config in preferences backups', async () => {
    await db.insert(schema.settings).values([
      { key: 'db_type', value: JSON.stringify('postgres') },
      { key: 'db_url', value: JSON.stringify('postgres://metapi:secret@db.example.com:5432/metapi') },
      { key: 'db_ssl', value: JSON.stringify(true) },
      { key: 'routing_fallback_unit_cost', value: JSON.stringify(0.25) },
    ]).run();

    const exported = await backupService.exportBackup('preferences');
    assert('preferences' in exported);
    const exportedSettingKeys = exported.preferences.settings.map(row => row.key);

    expect(exportedSettingKeys).toContain('routing_fallback_unit_cost');
    expect(exportedSettingKeys).not.toContain('db_type');
    expect(exportedSettingKeys).not.toContain('db_url');
    expect(exportedSettingKeys).not.toContain('db_ssl');
  });

  it('ignores imported runtime database config settings', async () => {
    const result = await backupService.importBackup({
      version: '2.1',
      timestamp: Date.now(),
      type: 'preferences',
      preferences: {
        settings: [
          { key: 'db_type', value: 'postgres' },
          { key: 'db_url', value: 'postgres://metapi:secret@db.example.com:5432/metapi' },
          { key: 'db_ssl', value: true },
          { key: 'routing_fallback_unit_cost', value: 0.25 },
        ],
      },
    });

    expect(result.sections.preferences).toBe(true);
    expect(result.appliedSettings).toEqual([
      { key: 'routing_fallback_unit_cost', value: 0.25 },
      { key: 'balance_cny_per_usd', value: 7 },
    ]);

    const settingsRows = await db.select().from(schema.settings).all() as SettingRow[];
    const savedKeys = settingsRows.map((row) => row.key);

    expect(savedKeys).toContain('routing_fallback_unit_cost');
    expect(savedKeys).not.toContain('db_type');
    expect(savedKeys).not.toContain('db_url');
    expect(savedKeys).not.toContain('db_ssl');
  });

  it('preserves local logs and runtime stats when importing account backups', async () => {
    const exportedAt = '2026-03-20T09:00:00.000Z';
    const localRuntimeAt = '2026-03-21T10:30:00.000Z';
    const site = await db.insert(schema.sites).values({
      name: 'backup-site',
      url: 'https://preserve.example.com',
      platform: 'new-api',
      status: 'active',
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'preserve-user',
      accessToken: 'session-token',
      apiToken: 'api-token',
      balance: 20,
      balanceUsed: 3,
      quota: 100,
      status: 'active',
      checkinEnabled: true,
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    const accountToken = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-preserve-token',
      source: 'manual',
      enabled: true,
      isDefault: true,
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-preserve-*',
      displayName: 'backup-route',
      modelMapping: JSON.stringify({ to: 'gpt-4o-mini' }),
      routeMode: 'pattern',
      routingStrategy: 'weighted',
      enabled: true,
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: accountToken.id,
      sourceModel: 'gpt-4o',
      priority: 1,
      weight: 10,
      enabled: true,
      manualOverride: false,
      successCount: 1,
      failCount: 0,
      totalLatencyMs: 200,
      totalCost: 0.5,
      lastUsedAt: exportedAt,
      lastSelectedAt: exportedAt,
      lastFailAt: null,
      consecutiveFailCount: 0,
      cooldownLevel: 0,
      cooldownUntil: null,
    }).run();

    const insertedChannel = await db.select()
      .from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, route.id))
      .get();

    expect(insertedChannel).toBeTruthy();

    const exported = await backupService.exportBackup('all');

    await db.update(schema.sites).set({
      name: 'mutated-local-site',
      updatedAt: localRuntimeAt,
    }).where(eq(schema.sites.id, site.id)).run();

    await db.update(schema.tokenRoutes).set({
      displayName: 'mutated-local-route',
      updatedAt: localRuntimeAt,
    }).where(eq(schema.tokenRoutes.id, route.id)).run();

    await db.update(schema.accounts).set({
      balanceUsed: 88,
      updatedAt: localRuntimeAt,
    }).where(eq(schema.accounts.id, account.id)).run();

    await db.update(schema.routeChannels).set({
      successCount: 77,
      failCount: 9,
      totalLatencyMs: 4_000_004_321,
      totalCost: 7.89,
      lastUsedAt: localRuntimeAt,
      lastSelectedAt: localRuntimeAt,
      lastFailAt: localRuntimeAt,
      consecutiveFailCount: 4,
      cooldownLevel: 2,
      cooldownUntil: localRuntimeAt,
    }).where(eq(schema.routeChannels.id, insertedChannel!.id)).run();

    await db.insert(schema.checkinLogs).values({
      accountId: account.id,
      status: 'success',
      message: 'local-checkin',
      reward: '1.5',
      createdAt: localRuntimeAt,
    }).run();

    await db.insert(schema.proxyLogs).values({
      routeId: route.id,
      channelId: insertedChannel!.id,
      accountId: account.id,
      modelRequested: 'gpt-4o',
      modelActual: 'gpt-4o',
      status: 'success',
      totalTokens: 4_000_000_321,
      estimatedCost: 0.123,
      createdAt: localRuntimeAt,
    }).run();

    const result = await backupService.importBackup(exported);

    expect(result.allImported).toBe(true);
    expect(result.sections.accounts).toBe(true);

    const restoredSite = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
    const restoredAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const restoredRoute = await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, route.id)).get();
    const restoredChannel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, insertedChannel!.id)).get();
    const restoredProxyLogs = await db.select().from(schema.proxyLogs).all();
    const restoredCheckinLogs = await db.select().from(schema.checkinLogs).all();

    expect(restoredSite?.name).toBe('backup-site');
    expect(restoredRoute?.displayName).toBe('backup-route');
    expect(restoredAccount?.balanceUsed).toBe(88);
    expect(restoredChannel?.successCount).toBe(77);
    expect(restoredChannel?.failCount).toBe(9);
    expect(restoredChannel?.totalLatencyMs).toBe(4_000_004_321);
    expect(restoredChannel?.totalCost).toBe(7.89);
    expect(restoredChannel?.lastUsedAt).toBe(localRuntimeAt);
    expect(restoredChannel?.lastSelectedAt).toBe(localRuntimeAt);
    expect(restoredChannel?.lastFailAt).toBe(localRuntimeAt);
    expect(restoredChannel?.consecutiveFailCount).toBe(4);
    expect(restoredChannel?.cooldownLevel).toBe(2);
    expect(restoredChannel?.cooldownUntil).toBe(localRuntimeAt);
    expect(restoredProxyLogs).toHaveLength(1);
    expect(restoredProxyLogs[0]?.accountId).toBe(account.id);
    expect(restoredProxyLogs[0]?.routeId).toBe(route.id);
    expect(restoredProxyLogs[0]?.channelId).toBe(insertedChannel!.id);
    expect(restoredProxyLogs[0]?.totalTokens).toBe(4_000_000_321);
    expect(restoredProxyLogs[0]?.createdAt).toBe(localRuntimeAt);
    expect(restoredCheckinLogs).toHaveLength(1);
    expect(restoredCheckinLogs[0]?.accountId).toBe(account.id);
    expect(restoredCheckinLogs[0]?.message).toBe('local-checkin');
    expect(restoredCheckinLogs[0]?.createdAt).toBe(localRuntimeAt);
  });

  it('preserves local-only state while replacing backup-owned config during account imports', async () => {
    const exportedAt = '2026-03-20T09:00:00.000Z';
    const localRuntimeAt = '2026-03-21T10:30:00.000Z';
    const site = await db.insert(schema.sites).values({
      name: 'backup-site',
      url: 'https://preserve-local-state.example.com',
      platform: 'new-api',
      status: 'active',
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'preserve-user',
      accessToken: 'session-token',
      apiToken: 'api-token',
      balance: 20,
      balanceUsed: 3,
      quota: 100,
      status: 'active',
      checkinEnabled: true,
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    const accountToken = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-preserve-token',
      source: 'manual',
      enabled: true,
      isDefault: true,
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-preserve-*',
      displayName: 'backup-route',
      modelMapping: JSON.stringify({ to: 'gpt-4o-mini' }),
      routeMode: 'pattern',
      routingStrategy: 'weighted',
      enabled: true,
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: accountToken.id,
      sourceModel: 'gpt-4o',
      priority: 1,
      weight: 10,
      enabled: true,
      manualOverride: false,
      successCount: 1,
      failCount: 0,
      totalLatencyMs: 200,
      totalCost: 0.5,
      lastUsedAt: exportedAt,
      lastSelectedAt: exportedAt,
      lastFailAt: null,
      consecutiveFailCount: 0,
      cooldownLevel: 0,
      cooldownUntil: null,
    }).run();

    const insertedChannel = await db.select()
      .from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, route.id))
      .get();

    expect(insertedChannel).toBeTruthy();

    await db.insert(schema.siteDisabledModels).values({
      siteId: site.id,
      modelName: 'gpt-backup-disabled',
      createdAt: exportedAt,
    }).run();

    await db.insert(schema.siteApiEndpoints).values([
      {
        siteId: site.id,
        url: 'https://api-a.example.com',
        enabled: true,
        sortOrder: 0,
        cooldownUntil: null,
        lastSelectedAt: exportedAt,
        lastFailedAt: null,
        lastFailureReason: null,
        createdAt: exportedAt,
        updatedAt: exportedAt,
      },
      {
        siteId: site.id,
        url: 'https://api-b.example.com',
        enabled: false,
        sortOrder: 1,
        cooldownUntil: exportedAt,
        lastSelectedAt: null,
        lastFailedAt: exportedAt,
        lastFailureReason: 'HTTP 429',
        createdAt: exportedAt,
        updatedAt: exportedAt,
      },
    ]).run();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'gpt-backup-manual',
        available: true,
        isManual: true,
        latencyMs: null,
        checkedAt: exportedAt,
      },
      {
        accountId: account.id,
        modelName: 'gpt-cached',
        available: false,
        isManual: false,
        latencyMs: 50,
        checkedAt: exportedAt,
      },
    ]).run();

    await db.insert(schema.tokenModelAvailability).values({
      tokenId: accountToken.id,
      modelName: 'gpt-token-cache',
      available: false,
      latencyMs: 33,
      checkedAt: exportedAt,
    }).run();

    await db.insert(schema.siteAnnouncements).values({
      siteId: site.id,
      platform: 'new-api',
      sourceKey: 'notice-1',
      title: 'Backup banner',
      content: 'Backup content',
      level: 'info',
      firstSeenAt: exportedAt,
      lastSeenAt: exportedAt,
      readAt: null,
      dismissedAt: null,
      rawPayload: '{"revision":"backup"}',
    }).run();

    const downstreamKey = await db.insert(schema.downstreamApiKeys).values({
      name: 'Backup Downstream',
      key: 'downstream-shared',
      description: 'backup config',
      groupName: 'team-a',
      tags: '["backup"]',
      enabled: false,
      expiresAt: '2026-12-31T00:00:00.000Z',
      maxCost: 25,
      usedCost: 1.5,
      maxRequests: 250,
      usedRequests: 2,
      supportedModels: '["gpt-4o"]',
      allowedRouteIds: `[${route.id}]`,
      siteWeightMultipliers: `{"${site.id}":1.25}`,
      excludedSiteIds: `[${site.id}]`,
      excludedCredentialRefs: JSON.stringify([
        { kind: 'account_token', siteId: site.id, accountId: account.id, tokenId: accountToken.id },
      ]),
      lastUsedAt: exportedAt,
      createdAt: exportedAt,
      updatedAt: exportedAt,
    }).returning().get();

    const exported = await backupService.exportBackup('accounts');
    assert('accounts' in exported);
    expect(exported.version).toBe('2.1');

    await db.insert(schema.events).values({
      type: 'status',
      title: 'keep-event',
      message: 'should stay after import',
      level: 'info',
      createdAt: localRuntimeAt,
    }).run();

    await db.insert(schema.proxyVideoTasks).values({
      publicId: 'video-task-1',
      ownerType: 'managed_key',
      ownerId: String(downstreamKey.id),
      upstreamVideoId: 'upstream-video-1',
      siteUrl: site.url,
      tokenValue: account.accessToken,
      createdAt: localRuntimeAt,
      updatedAt: localRuntimeAt,
    }).run();

    await db.insert(schema.proxyFiles).values({
      publicId: 'proxy-file-1',
      ownerType: 'message',
      ownerId: 'msg-1',
      filename: 'snapshot.json',
      mimeType: 'application/json',
      byteSize: 4,
      sha256: 'abcd',
      contentBase64: 'e30=',
      createdAt: localRuntimeAt,
      updatedAt: localRuntimeAt,
    }).run();

    await db.update(schema.sites).set({
      name: 'local-site-name',
      updatedAt: localRuntimeAt,
    }).where(eq(schema.sites.id, site.id)).run();

    await db.delete(schema.siteApiEndpoints)
      .where(eq(schema.siteApiEndpoints.siteId, site.id))
      .run();
    await db.insert(schema.siteApiEndpoints).values({
      siteId: site.id,
      url: 'https://api-local-only.example.com',
      enabled: true,
      sortOrder: 9,
      cooldownUntil: null,
      lastSelectedAt: localRuntimeAt,
      lastFailedAt: null,
      lastFailureReason: null,
      createdAt: localRuntimeAt,
      updatedAt: localRuntimeAt,
    }).run();

    await db.update(schema.tokenRoutes).set({
      displayName: 'local-route-name',
      updatedAt: localRuntimeAt,
    }).where(eq(schema.tokenRoutes.id, route.id)).run();

    await db.update(schema.accounts).set({
      balanceUsed: 99,
      lastCheckinAt: localRuntimeAt,
      lastBalanceRefresh: localRuntimeAt,
      updatedAt: localRuntimeAt,
    }).where(eq(schema.accounts.id, account.id)).run();

    await db.update(schema.routeChannels).set({
      successCount: 77,
      failCount: 9,
      totalLatencyMs: 4321,
      totalCost: 7.89,
      lastUsedAt: localRuntimeAt,
      lastSelectedAt: localRuntimeAt,
      lastFailAt: localRuntimeAt,
      consecutiveFailCount: 4,
      cooldownLevel: 2,
      cooldownUntil: localRuntimeAt,
    }).where(eq(schema.routeChannels.id, insertedChannel!.id)).run();

    await db.delete(schema.siteDisabledModels)
      .where(eq(schema.siteDisabledModels.siteId, site.id))
      .run();
    await db.insert(schema.siteDisabledModels).values({
      siteId: site.id,
      modelName: 'gpt-local-disabled',
      createdAt: localRuntimeAt,
    }).run();

    await db.delete(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .run();
    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'gpt-local-manual',
        available: true,
        isManual: true,
        latencyMs: null,
        checkedAt: localRuntimeAt,
      },
      {
        accountId: account.id,
        modelName: 'gpt-cached',
        available: true,
        isManual: false,
        latencyMs: 777,
        checkedAt: localRuntimeAt,
      },
    ]).run();

    await db.update(schema.tokenModelAvailability).set({
      available: true,
      latencyMs: 888,
      checkedAt: localRuntimeAt,
    }).where(eq(schema.tokenModelAvailability.tokenId, accountToken.id)).run();

    await db.update(schema.siteAnnouncements).set({
      title: 'Local banner',
      content: 'Local content',
      lastSeenAt: localRuntimeAt,
      readAt: localRuntimeAt,
      dismissedAt: localRuntimeAt,
      rawPayload: '{"revision":"local"}',
    }).where(eq(schema.siteAnnouncements.siteId, site.id)).run();

    await db.update(schema.downstreamApiKeys).set({
      name: 'Local Mutated Downstream',
      description: 'local config',
      groupName: 'team-local',
      tags: '["local"]',
      enabled: true,
      expiresAt: '2027-01-01T00:00:00.000Z',
      maxCost: 999,
      usedCost: 44,
      maxRequests: 999,
      usedRequests: 55,
      supportedModels: '["gpt-local"]',
      allowedRouteIds: '[999]',
      siteWeightMultipliers: '{"999":9}',
      excludedSiteIds: '[999]',
      excludedCredentialRefs: '[{"kind":"default_api_key","siteId":999,"accountId":999}]',
      lastUsedAt: localRuntimeAt,
      updatedAt: localRuntimeAt,
    }).where(eq(schema.downstreamApiKeys.id, downstreamKey.id)).run();

    const localOnlyDownstreamKey = await db.insert(schema.downstreamApiKeys).values({
      name: 'Local Only Downstream',
      key: 'downstream-local-only',
      usedCost: 7,
      usedRequests: 8,
      lastUsedAt: localRuntimeAt,
      createdAt: localRuntimeAt,
      updatedAt: localRuntimeAt,
    }).returning().get();

    await db.insert(schema.checkinLogs).values({
      accountId: account.id,
      status: 'success',
      message: 'local-checkin',
      reward: '1.5',
      createdAt: localRuntimeAt,
    }).run();

    await db.insert(schema.proxyLogs).values([
      {
        routeId: route.id,
        channelId: insertedChannel!.id,
        accountId: account.id,
        downstreamApiKeyId: downstreamKey.id,
        modelRequested: 'gpt-4o',
        modelActual: 'gpt-4o',
        status: 'success',
        totalTokens: 321,
        estimatedCost: 0.123,
        createdAt: localRuntimeAt,
      },
      {
        routeId: route.id,
        channelId: insertedChannel!.id,
        accountId: account.id,
        downstreamApiKeyId: localOnlyDownstreamKey.id,
        modelRequested: 'gpt-4o-mini',
        modelActual: 'gpt-4o-mini',
        status: 'failed',
        totalTokens: 654,
        estimatedCost: 0.456,
        createdAt: localRuntimeAt,
      },
    ]).run();

    const result = await backupService.importBackup(exported);

    expect(result.allImported).toBe(true);
    expect(result.sections.accounts).toBe(true);

    const restoredSite = await db.select().from(schema.sites).where(eq(schema.sites.id, site.id)).get();
    const restoredAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const restoredRoute = await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, route.id)).get();
    const restoredChannel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, insertedChannel!.id)).get();
    const restoredSiteApiEndpoints = await db.select()
      .from(schema.siteApiEndpoints)
      .where(eq(schema.siteApiEndpoints.siteId, site.id))
      .orderBy(asc(schema.siteApiEndpoints.sortOrder), asc(schema.siteApiEndpoints.id))
      .all();
    const restoredDisabledModels = await db.select().from(schema.siteDisabledModels).all();
    const restoredAvailability = await db.select().from(schema.modelAvailability).all() as ModelAvailabilityRow[];
    const restoredTokenAvailability = await db.select().from(schema.tokenModelAvailability).all();
    const restoredAnnouncements = await db.select().from(schema.siteAnnouncements).all();
    const restoredDownstreamKeys = await db.select().from(schema.downstreamApiKeys).all();
    const restoredProxyLogs = await db.select().from(schema.proxyLogs).all() as ProxyLogRow[];
    const restoredCheckinLogs = await db.select().from(schema.checkinLogs).all();
    const restoredEvents = await db.select().from(schema.events).all();
    const restoredProxyVideoTasks = await db.select().from(schema.proxyVideoTasks).all();
    const restoredProxyFiles = await db.select().from(schema.proxyFiles).all();

    expect(restoredSite?.name).toBe('backup-site');
    expect(restoredRoute?.displayName).toBe('backup-route');
    expect(restoredAccount?.balanceUsed).toBe(99);
    expect(restoredAccount?.lastCheckinAt).toBe(localRuntimeAt);
    expect(restoredAccount?.lastBalanceRefresh).toBe(localRuntimeAt);
    expect(restoredChannel?.successCount).toBe(77);
    expect(restoredChannel?.failCount).toBe(9);
    expect(restoredChannel?.totalLatencyMs).toBe(4321);
    expect(restoredChannel?.totalCost).toBe(7.89);
    expect(restoredChannel?.lastUsedAt).toBe(localRuntimeAt);
    expect(restoredChannel?.lastSelectedAt).toBe(localRuntimeAt);
    expect(restoredChannel?.lastFailAt).toBe(localRuntimeAt);
    expect(restoredChannel?.consecutiveFailCount).toBe(4);
    expect(restoredChannel?.cooldownLevel).toBe(2);
    expect(restoredChannel?.cooldownUntil).toBe(localRuntimeAt);

    expect(restoredSiteApiEndpoints).toEqual([
      expect.objectContaining({
        siteId: site.id,
        url: 'https://api-a.example.com',
        enabled: true,
        sortOrder: 0,
        cooldownUntil: null,
        lastFailureReason: null,
      }),
      expect.objectContaining({
        siteId: site.id,
        url: 'https://api-b.example.com',
        enabled: false,
        sortOrder: 1,
        cooldownUntil: exportedAt,
        lastFailureReason: 'HTTP 429',
      }),
    ]);

    expect(restoredDisabledModels).toEqual([
      expect.objectContaining({ siteId: site.id, modelName: 'gpt-backup-disabled' }),
    ]);

    const restoredManualModels = restoredAvailability
      .filter((row) => row.isManual)
      .map((row) => row.modelName)
      .sort();
    expect(restoredManualModels).toEqual(['gpt-backup-manual']);
    const restoredCachedModel = restoredAvailability.find((row) => row.modelName === 'gpt-cached' && !row.isManual);
    expect(restoredCachedModel).toEqual(expect.objectContaining({
      available: true,
      latencyMs: 777,
      checkedAt: localRuntimeAt,
    }));

    expect(restoredTokenAvailability).toEqual([
      expect.objectContaining({
        tokenId: accountToken.id,
        modelName: 'gpt-token-cache',
        available: true,
        latencyMs: 888,
        checkedAt: localRuntimeAt,
      }),
    ]);

    expect(restoredAnnouncements).toEqual([
      expect.objectContaining({
        siteId: site.id,
        title: 'Local banner',
        content: 'Local content',
        lastSeenAt: localRuntimeAt,
        readAt: localRuntimeAt,
        dismissedAt: localRuntimeAt,
        rawPayload: '{"revision":"local"}',
      }),
    ]);

    expect(restoredDownstreamKeys).toEqual([
      expect.objectContaining({
        name: 'Backup Downstream',
        key: 'downstream-shared',
        description: 'backup config',
        groupName: 'team-a',
        tags: '["backup"]',
        enabled: false,
        expiresAt: '2026-12-31T00:00:00.000Z',
        maxCost: 25,
        usedCost: 44,
        maxRequests: 250,
        usedRequests: 55,
        supportedModels: '["gpt-4o"]',
        allowedRouteIds: `[${route.id}]`,
        siteWeightMultipliers: `{"${site.id}":1.25}`,
        excludedSiteIds: `[${site.id}]`,
        excludedCredentialRefs: `[{"kind":"account_token","siteId":${site.id},"accountId":${account.id},"tokenId":${accountToken.id}}]`,
        lastUsedAt: localRuntimeAt,
      }),
    ]);

    expect(restoredProxyLogs).toHaveLength(2);
    const matchedDownstreamLog = restoredProxyLogs.find((row) => row.totalTokens === 321);
    const orphanedDownstreamLog = restoredProxyLogs.find((row) => row.totalTokens === 654);
    expect(matchedDownstreamLog?.downstreamApiKeyId).toBe(restoredDownstreamKeys[0]?.id);
    expect(orphanedDownstreamLog?.downstreamApiKeyId).toBeNull();
    expect(restoredCheckinLogs).toEqual([
      expect.objectContaining({
        accountId: account.id,
        message: 'local-checkin',
      }),
    ]);
    expect(restoredEvents).toHaveLength(1);
    expect(restoredProxyVideoTasks).toEqual([
      expect.objectContaining({
        publicId: 'video-task-1',
        ownerType: 'managed_key',
        ownerId: String(restoredDownstreamKeys[0].id),
      }),
    ]);
    expect(restoredProxyFiles).toHaveLength(1);
  });

  it('only preserves a local owner ID for the same downstream key during restore', async () => {
    const original = await db.insert(schema.downstreamApiKeys).values({
      name: 'Local key',
      key: 'local-original',
    }).returning().get();
    const exported = await backupService.exportBackup('accounts');
    if (!('accounts' in exported)) throw new Error('Expected an accounts backup');
    const result = await backupService.importBackup({
      ...exported,
      accounts: {
        ...exported.accounts,
        downstreamApiKeys: [
          { id: original.id, name: 'Local key', key: 'replacement' },
          { id: original.id + 100, name: 'Renamed', key: original.key },
        ],
      },
    });

    expect(result.allImported).toBe(true);
    const keys = await db.select().from(schema.downstreamApiKeys).all();
    expect(keys).toHaveLength(2);
    expect(keys.find((key) => key.key === original.key)?.id).toBe(original.id);
    expect(keys.find((key) => key.key === 'replacement')?.id).toBeGreaterThan(original.id);
  });

  it('keeps importing native v2.0 backups without the new v2.1 config arrays', async () => {
    const localDownstreamKey = await db.insert(schema.downstreamApiKeys).values({
      name: 'Local downstream',
      key: 'local-downstream-key',
      usedCost: 12,
      usedRequests: 3,
      createdAt: '2026-03-21T08:00:00.000Z',
      updatedAt: '2026-03-21T08:00:00.000Z',
    }).returning().get();

    const payload = {
      version: '2.0',
      timestamp: Date.now(),
      type: 'accounts',
      accounts: {
        sites: [
          {
            id: 1,
            name: 'Legacy native site',
            url: 'https://legacy-native.example.com',
            externalCheckinUrl: null,
            platform: 'new-api',
            proxyUrl: null,
            useSystemProxy: false,
            customHeaders: null,
            status: 'active',
            isPinned: false,
            sortOrder: 0,
            globalWeight: 1,
            apiKey: null,
            createdAt: '2026-03-20T00:00:00.000Z',
            updatedAt: '2026-03-20T00:00:00.000Z',
          },
        ],
        accounts: [
          {
            id: 1,
            siteId: 1,
            username: 'legacy-user',
            accessToken: 'legacy-session-token',
            apiToken: 'legacy-api-token',
            balance: 10,
            quota: 20,
            unitCost: null,
            valueScore: 0,
            status: 'active',
            isPinned: false,
            sortOrder: 0,
            checkinEnabled: true,
            extraConfig: null,
            createdAt: '2026-03-20T00:00:00.000Z',
            updatedAt: '2026-03-20T00:00:00.000Z',
          },
        ],
        accountTokens: [],
        tokenRoutes: [],
        routeChannels: [],
        routeGroupSources: [],
      },
    } as Record<string, unknown>;

    const result = await backupService.importBackup(payload);

    expect(result.allImported).toBe(true);
    expect(result.sections.accounts).toBe(true);

    const restoredSites = await db.select().from(schema.sites).all();
    const restoredAccounts = await db.select().from(schema.accounts).all();
    const restoredDownstreamKeys = await db.select().from(schema.downstreamApiKeys).all();

    expect(restoredSites).toHaveLength(1);
    expect(restoredAccounts).toHaveLength(1);
    expect(restoredSites[0]?.preserveOriginalContent).toBe(false);
    expect(restoredAccounts[0]?.username).toBe('legacy-user');
    expect(restoredDownstreamKeys).toHaveLength(1);
    expect(restoredDownstreamKeys[0]?.id).toBe(localDownstreamKey.id);
    expect(restoredDownstreamKeys[0]?.key).toBe('local-downstream-key');
  });

  it('rejects oversized URLs before normalizing an origin or committing any backup section', async () => {
    const url = 'https://example.org' + '/'.repeat(8192);
    const timestamp = Date.now();
    for (const data of [
      { timestamp, version: '2.0', accounts: { accounts: [{ site_url: url }] } },
      { timestamp, preferences: { settings: [{ key: 'telegram_api_base_url', value: url }] } },
    ]) {
      await expect(backupService.importBackup(data)).rejects.toMatchObject({
        statusCode: 400, message: expect.stringContaining('8192'), result: { committedSections: [] },
      });
    }
  });

  it.each(['oneapi', 'One Hub', 'done_hub', 'veloera', 'gemini-cli', 'unrecognized-panel'])(
    'All API Hub 导入不把 %s 悄悄改绑为 New API 或 URL 提示的平台', async (siteType) => {
      await db.insert(schema.sites).values({ id: 8, name: 'keep', url: 'https://kept.example.test', platform: 'new-api' }).run();
      await expect(backupService.importBackup({
        version: '2.1', timestamp: Date.now(),
        accounts: { accounts: [{
          id: 'foreign', site_type: siteType, site_url: 'https://api.openai.com', site_name: 'sample',
          account_info: { id: 11, username: 'sample', access_token: 'fixture' },
        }] },
      })).rejects.toMatchObject({ statusCode: 400, result: { committedSections: [] } });
      expect(await db.select().from(schema.sites).all()).toMatchObject([{ id: 8, platform: 'new-api' }]);
    },
  );

  it('imports ALL-API-Hub style payload with accounts and preferences', async () => {
    const payload = {
      timestamp: Date.now(),
      accounts: {
        accounts: [
          {
            site_url: 'https://legacy.example.com',
            site_type: 'new-api',
            site_name: 'legacy-site',
            username: 'legacy-user',
            authType: 'session',
            account_info: {
              id: 7788,
              username: 'legacy-user',
              access_token: 'legacy-session-token',
              quota: 100000,
              today_quota_consumption: 50000,
            },
            checkIn: {
              autoCheckInEnabled: true,
            },
            created_at: '2026-02-01T00:00:00.000Z',
            updated_at: '2026-02-02T00:00:00.000Z',
          },
        ],
      },
      preferences: {
        locale: 'zh-CN',
      },
      channelConfigs: {
        order: ['a', 'b'],
      },
      apiCredentialProfiles: {
        default: 'main',
      },
      tagStore: {
        groups: ['test'],
      },
    } as Record<string, unknown>;

    const result = await backupService.importBackup(payload);
    expect(result.allImported).toBe(true);
    expect(result.sections.accounts).toBe(true);
    expect(result.sections.preferences).toBe(true);
    expect(result.appliedSettings.length).toBeGreaterThan(0);

    const sites = await db.select().from(schema.sites).all();
    const accounts = await db.select().from(schema.accounts).all();
    const settings = await db.select().from(schema.settings).all() as SettingRow[];

    expect(sites.length).toBe(1);
    expect(accounts.length).toBe(1);
    expect(accounts[0].username).toBe('legacy-user');
    expect(settings.some((row) => row.key === 'legacy_preferences_ref_v2')).toBe(true);
  });

  it('imports ALL-API-Hub V2 backups into native offline connections and summaries', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockImplementation(async () => {
      throw new Error('network access should not happen during offline import');
    });

    try {
      const payload = {
        version: '2.0',
        timestamp: Date.now(),
        accounts: {
          accounts: [
            {
              id: 'managed-account',
              site_url: 'https://newapi.example.com',
              site_type: 'new-api',
              site_name: 'Managed Site',
              authType: 'access_token',
              account_info: {
                id: 7788,
                username: 'managed-user',
                access_token: 'managed-session-token',
                quota: 100000,
                today_quota_consumption: 50000,
              },
              checkIn: {
                autoCheckInEnabled: true,
              },
              created_at: '2026-02-01T00:00:00.000Z',
              updated_at: '2026-02-02T00:00:00.000Z',
            },
            {
              id: 'cookie-account',
              site_url: 'https://cookie.example.com',
              site_type: 'new-api',
              site_name: 'Cookie Site',
              username: 'cookie-user',
              authType: 'cookie',
              cookieAuth: {
                sessionCookie: 'sid=cookie-session',
              },
              checkIn: {
                autoCheckInEnabled: false,
              },
              created_at: '2026-02-03T00:00:00.000Z',
              updated_at: '2026-02-04T00:00:00.000Z',
            },
            {
              id: 'direct-openai-account',
              site_url: 'https://api.openai.com',
              site_type: 'openai',
              site_name: 'OpenAI Direct',
              username: 'openai-account',
              authType: 'access_token',
              account_info: {
                username: 'openai-account',
                access_token: 'sk-openai-account',
              },
              created_at: '2026-02-05T00:00:00.000Z',
              updated_at: '2026-02-06T00:00:00.000Z',
            },
            {
              id: 'sub2api-account',
              site_url: 'https://sub2api.example.com',
              site_type: 'sub2api',
              site_name: 'Sub2API',
              authType: 'access_token',
              account_info: {
                id: 99,
                username: 'sub2-user',
                access_token: 'sub2-session-token',
              },
              sub2apiAuth: {
                refreshToken: 'sub2-refresh-token',
                tokenExpiresAt: 1735689600000,
              },
              checkIn: {
                autoCheckInEnabled: true,
              },
              created_at: '2026-02-07T00:00:00.000Z',
              updated_at: '2026-02-08T00:00:00.000Z',
            },
            {
              id: 'skipped-none-account',
              site_url: 'https://skip-none.example.com',
              site_type: 'new-api',
              site_name: 'Skip None',
              authType: 'none',
              username: 'skip-none-user',
              created_at: '2026-02-09T00:00:00.000Z',
              updated_at: '2026-02-10T00:00:00.000Z',
            },
            {
              id: 'skipped-empty-account',
              site_url: 'https://skip-empty.example.com',
              site_type: 'new-api',
              site_name: 'Skip Empty',
              authType: 'access_token',
              account_info: {
                username: 'skip-empty-user',
              },
              created_at: '2026-02-11T00:00:00.000Z',
              updated_at: '2026-02-12T00:00:00.000Z',
            },
          ],
          bookmarks: [
            {
              id: 'bookmark-1',
              name: 'Ignored Bookmark',
              url: 'https://bookmark.example.com',
            },
          ],
          pinnedAccountIds: ['direct-openai-account'],
          orderedAccountIds: ['managed-account', 'cookie-account', 'direct-openai-account'],
          last_updated: 1735689600000,
        },
        preferences: {
          language: 'zh-CN',
        },
        channelConfigs: {
          bySite: {
            demo: { enabled: true },
          },
        },
        tagStore: {
          version: 1,
          tagsById: {},
        },
        apiCredentialProfiles: {
          version: 2,
          profiles: [
            {
              id: 'profile-openai',
              name: 'OpenAI Profile',
              apiType: 'openai',
              baseUrl: 'https://api.openai.com/v1',
              apiKey: 'sk-profile-openai',
              tagIds: [],
              notes: '',
              createdAt: 1735689601000,
              updatedAt: 1735689602000,
            },
            {
              id: 'profile-anthropic',
              name: 'Claude Profile',
              apiType: 'anthropic',
              baseUrl: 'https://api.anthropic.com/v1',
              apiKey: 'sk-profile-claude',
              tagIds: [],
              notes: '',
              createdAt: 1735689603000,
              updatedAt: 1735689604000,
            },
            {
              id: 'profile-gemini',
              name: 'Gemini Profile',
              apiType: 'google',
              baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
              apiKey: 'gemini-profile-key',
              tagIds: [],
              notes: '',
              createdAt: 1735689605000,
              updatedAt: 1735689606000,
            },
            {
              id: 'profile-compat-fallback',
              name: 'Compat Profile',
              apiType: 'openai-compatible',
              baseUrl: 'https://compat.example.com/v1',
              apiKey: 'sk-compat-profile',
              tagIds: [],
              notes: '',
              createdAt: 1735689607000,
              updatedAt: 1735689608000,
            },
          ],
          lastUpdated: 1735689609000,
        },
      } as Record<string, unknown>;

      const result = await backupService.importBackup(payload);
      const { summary, warnings } = result;
      assert.isDefined(summary);

      expect(result.allImported).toBe(true);
      expect(result.sections.accounts).toBe(true);
      expect(result.sections.preferences).toBe(true);
      expect(summary).toMatchObject({
        importedAccounts: 4,
        importedProfiles: 4,
        importedApiKeyConnections: 5,
        importedSites: 7,
        skippedAccounts: 2,
      });
      expect(summary.ignoredSections).toEqual(
        expect.arrayContaining(['accounts.bookmarks', 'channelConfigs', 'tagStore']),
      );
      expect(warnings).toEqual(
        expect.arrayContaining([
          expect.stringContaining('skipped-none-account'),
          expect.stringContaining('skipped-empty-account'),
        ]),
      );

      const sites = await db.select().from(schema.sites).all() as SiteRow[];
      const accounts = await db.select().from(schema.accounts).all() as AccountRow[];
      const accountTokens = await db.select().from(schema.accountTokens).all() as AccountTokenRow[];
      const settings = await db.select().from(schema.settings).all() as SettingRow[];

      expect(fetchSpy).not.toHaveBeenCalled();
      expect(sites).toHaveLength(7);
      expect(accounts).toHaveLength(8);
      expect(accountTokens).toHaveLength(5);
      expect(settings.some((row) => row.key === 'legacy_preferences_ref_v2')).toBe(true);
      expect(settings.some((row) => row.key === 'legacy_channel_configs_ref_v2')).toBe(true);
      expect(settings.some((row) => row.key === 'legacy_tag_store_ref_v2')).toBe(true);
      expect(settings.some((row) => row.key === 'legacy_api_credential_profiles_ref_v2')).toBe(false);

      const managedAccount = accounts.find((row) => row.username === 'managed-user');
      const cookieAccount = accounts.find((row) => row.username === 'cookie-user');
      const openAiAccount = accounts.find((row) => row.username === 'openai-account');
      const sub2apiAccount = accounts.find((row) => row.username === 'sub2-user');
      const openAiProfileAccount = accounts.find((row) => row.username === 'OpenAI Profile');
      const claudeProfileAccount = accounts.find((row) => row.username === 'Claude Profile');
      const geminiProfileAccount = accounts.find((row) => row.username === 'Gemini Profile');
      const compatProfileAccount = accounts.find((row) => row.username === 'Compat Profile');

      expect(managedAccount?.accessToken).toBe('managed-session-token');
      expect(managedAccount?.apiToken).toBeNull();
      expect(managedAccount?.checkinEnabled).toBe(true);
      expect(JSON.parse(managedAccount?.extraConfig || '{}')).toMatchObject({
        credentialMode: 'session',
        platformUserId: 7788,
      });

      expect(cookieAccount?.accessToken).toBe('sid=cookie-session');
      expect(cookieAccount?.checkinEnabled).toBe(false);
      expect(JSON.parse(cookieAccount?.extraConfig || '{}')).toMatchObject({
        credentialMode: 'session',
      });

      expect(openAiAccount?.accessToken).toBe('');
      expect(openAiAccount?.apiToken).toBe('sk-openai-account');
      expect(openAiAccount?.checkinEnabled).toBe(false);
      expect(JSON.parse(openAiAccount?.extraConfig || '{}')).toMatchObject({
        credentialMode: 'apikey',
      });

      expect(sub2apiAccount?.accessToken).toBe('sub2-session-token');
      expect(JSON.parse(sub2apiAccount?.extraConfig || '{}')).toMatchObject({
        credentialMode: 'session',
        platformUserId: 99,
        sub2apiAuth: {
          refreshToken: 'sub2-refresh-token',
          tokenExpiresAt: 1735689600000,
        },
      });

      expect(openAiProfileAccount?.accessToken).toBe('');
      expect(openAiProfileAccount?.apiToken).toBe('sk-profile-openai');
      expect(JSON.parse(openAiProfileAccount?.extraConfig || '{}')).toMatchObject({
        credentialMode: 'apikey',
      });
      expect(claudeProfileAccount?.apiToken).toBe('sk-profile-claude');
      expect(geminiProfileAccount?.apiToken).toBe('gemini-profile-key');
      expect(compatProfileAccount?.apiToken).toBe('sk-compat-profile');

      const openAiSite = sites.find((row) => row.platform === 'openai' && row.url === 'https://api.openai.com');
      expect(openAiSite).toBeTruthy();
      expect(accounts.filter((row) => row.siteId === openAiSite?.id)).toHaveLength(2);

      expect(accountTokens.map((row) => row.token).sort()).toEqual([
        'gemini-profile-key',
        'sk-compat-profile',
        'sk-openai-account',
        'sk-profile-claude',
        'sk-profile-openai',
      ]);
      expect(accountTokens.every((row) => row.name === 'default' && row.isDefault && row.source === 'legacy')).toBe(true);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('preserves apikey credential mode when importing a Nodecode ALL-API-Hub V2 account', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockImplementation(async () => {
      throw new Error('network access should not happen during offline import');
    });

    try {
      const payload = {
        version: '2.0',
        timestamp: Date.now(),
        accounts: {
          accounts: [
            {
              id: 'direct-nodecode-account',
              site_url: 'https://api.nodecode.ai/v1',
              site_type: 'nodecode',
              site_name: 'Nodecode Gateway',
              username: 'nodecode-account',
              authType: 'access_token',
              account_info: {
                username: 'nodecode-account',
                access_token: 'sk-nc-imported-key',
              },
              created_at: '2026-02-05T00:00:00.000Z',
              updated_at: '2026-02-06T00:00:00.000Z',
            },
          ],
        },
      } as Record<string, unknown>;

      const result = await backupService.importBackup(payload);
      expect(result.allImported).toBe(true);

      const sites = await db.select().from(schema.sites).all() as SiteRow[];
      const accounts = await db.select().from(schema.accounts).all() as AccountRow[];
      const nodecodeSite = sites.find((row) => row.platform === 'nodecode');
      const nodecodeAccount = accounts.find((row) => row.siteId === nodecodeSite?.id);

      expect(nodecodeSite?.url).toBe('https://api.nodecode.ai');
      expect(nodecodeAccount?.accessToken).toBe('');
      expect(nodecodeAccount?.apiToken).toBe('sk-nc-imported-key');
      expect(JSON.parse(nodecodeAccount?.extraConfig || '{}')).toMatchObject({
        credentialMode: 'apikey',
      });
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it.each(['One API', 'onehub', 'done_hub', 'Veloera', 'gemini-cli'])('备份包含 %s 时在写入前拒绝', async (platform) => {
    await db.insert(schema.sites).values({ id: 9, name: 'keep', url: 'https://keep.example.test', platform: 'new-api' }).run();
    const accounts = {
      sites: [{ id: 1, name: 'fixture', url: 'https://site.example.test', platform }],
      accounts: [], accountTokens: [], tokenRoutes: [], routeChannels: [], routeGroupSources: [],
    };
    await expect(backupService.importBackup({ timestamp: Date.now(), accounts })).rejects.toThrow('停止支持');
    expect(await db.select().from(schema.sites).all()).toMatchObject([{ id: 9, platform: 'new-api' }]);
    expect(queueRefreshSpy).not.toHaveBeenCalled();
  });

  it('备份中的来源字段不能让手动停用的令牌获得自动恢复资格', async () => {
    const site = await db.insert(schema.sites).values({ name: 'fixture', platform: 'sub2api', url: 'https://panel.example.test' }).returning().get();
    const owner = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'sample' }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      name: 'key', token: 'fixture-key', accountId: owner.id, enabled: false, source: 'manual',
    }).returning().get();
    const data = await backupService.exportBackup('accounts');
    if (!('accounts' in data)) throw new Error('缺少账号备份');
    data.accounts.accountTokens[0].source = 'sync_unavailable';
    await backupService.importBackup({ ...data });
    const { syncTokensFromUpstream } = await import('./accountTokenService.js');
    await syncTokensFromUpstream(owner.id, [{ key: token.token, enabled: true, name: token.name }]);
    expect(await db.select().from(schema.accountTokens).all()).toMatchObject([{ id: token.id, enabled: false, isDefault: false }]);
  });

  it('拒绝使用保留站点夹带的旧 OAuth 身份，导出设置不携带清理标记', async () => {
    const accounts = {
      sites: [{ id: 1, name: 'fixture', url: 'https://site.example.test', platform: 'gemini' }],
      accounts: [{ id: 1, siteId: 1, accessToken: 'sample', extraConfig: '{"oauth":{"provider":"gemini-cli"}}' }],
      accountTokens: [], tokenRoutes: [], routeChannels: [], routeGroupSources: [],
    };
    await expect(backupService.importBackup({ timestamp: Date.now(), accounts })).rejects.toThrow('停止支持');
    await db.insert(schema.settings).values({ key: 'retired_upstream_cleanup_v1', value: 'true' }).run();
    const backup = await backupService.exportBackup('preferences');
    expect(JSON.stringify(backup)).not.toContain('retired_upstream_cleanup_v1');
  });

  it('backfills oauth columns from extraConfig when importing older backups', async () => {
    const payload = {
      timestamp: Date.now(),
      accounts: {
        sites: [
          {
            id: 1,
            name: 'codex-site',
            url: 'https://codex.example.com',
            platform: 'chatgpt-account',
            proxyUrl: null,
            status: 'active',
            isPinned: false,
            sortOrder: 0,
            apiKey: null,
            createdAt: '2026-03-01T00:00:00.000Z',
            updatedAt: '2026-03-01T00:00:00.000Z',
            externalCheckinUrl: null,
            useSystemProxy: false,
            globalWeight: 1,
            customHeaders: null,
          },
        ],
        accounts: [
          {
            id: 10,
            siteId: 1,
            username: 'oauth-user',
            accessToken: 'oauth-access-token',
            apiToken: null,
            balance: 0,
            balanceUsed: 0,
            quota: 0,
            unitCost: null,
            valueScore: 0,
            status: 'active',
            isPinned: false,
            sortOrder: 0,
            checkinEnabled: true,
            lastCheckinAt: null,
            lastBalanceRefresh: null,
            extraConfig: JSON.stringify({
              credentialMode: 'session',
              oauth: {
                provider: 'antigravity',
                accountId: 'oauth-user@example.com',
                accountKey: 'oauth-user@example.com',
                projectId: 'oauth-project-id',
                refreshToken: 'oauth-refresh-token',
              },
            }),
            createdAt: '2026-03-01T00:00:00.000Z',
            updatedAt: '2026-03-01T00:00:00.000Z',
            oauthProvider: null,
            oauthAccountKey: null,
            oauthProjectId: null,
          },
        ],
        accountTokens: [],
        tokenRoutes: [],
        routeChannels: [],
      },
    } as Record<string, unknown>;

    const result = await backupService.importBackup(payload);

    expect(result.allImported).toBe(true);
    expect(result.sections.accounts).toBe(true);

    const restoredAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, 10)).get();

    expect(restoredAccount?.oauthProvider).toBe('antigravity');
    expect(restoredAccount?.oauthAccountKey).toBe('oauth-user@example.com');
    expect(restoredAccount?.oauthProjectId).toBe('oauth-project-id');
  });

  it('exports configured backup payload to webdav and records sync state', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockResolvedValue(new Response(null, { status: 201 }));

    await db.insert(schema.settings).values({
      key: 'backup_webdav_config_v1',
      value: JSON.stringify({
        enabled: true,
        fileUrl: 'https://dav.example.com/backups/metapi-preferences.json',
        username: 'alice',
        password: 'secret-pass',
        exportType: 'preferences',
        autoSyncEnabled: false,
        autoSyncCron: '0 * * * *',
      }),
    }).run();
    await db.insert(schema.settings).values({
      key: 'ui_locale',
      value: JSON.stringify('zh-CN'),
    }).run();

    const result = await backupService.exportBackupToWebdav();

    expect(result).toMatchObject({
      success: true,
      fileUrl: 'https://dav.example.com/backups/metapi-preferences.json',
      exportType: 'preferences',
    });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [targetUrl, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(targetUrl).toBe('https://dav.example.com/backups/metapi-preferences.json');
    expect(init.method).toBe('PUT');
    expect(init.headers).toMatchObject({
      Authorization: `Basic ${Buffer.from('alice:secret-pass').toString('base64')}`,
      'Content-Type': 'application/json',
    });
    const payload = JSON.parse(String(init.body));
    expect(payload.type).toBe('preferences');
    expect(payload.preferences.settings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ key: 'ui_locale', value: 'zh-CN' }),
      ]),
    );

    const syncState = await db.select().from(schema.settings).where(eq(schema.settings.key, 'backup_webdav_state_v1')).get();
    expect(syncState?.value).toContain('"lastSyncAt"');
    expect(syncState?.value).toContain('"lastError":null');

    fetchSpy.mockRestore();
  });

  it('imports backup payload from webdav into local data', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const remotePayload = {
      version: '2.0',
      timestamp: Date.now(),
      accounts: {
        sites: [
          {
            id: 1,
            name: 'remote-site',
            url: 'https://remote.example.com',
            platform: 'new-api',
            externalCheckinUrl: null,
            proxyUrl: null,
            useSystemProxy: false,
            customHeaders: null,
            status: 'active',
            isPinned: false,
            sortOrder: 0,
            globalWeight: 1,
            apiKey: null,
            createdAt: '2026-03-20T00:00:00.000Z',
            updatedAt: '2026-03-20T00:00:00.000Z',
          },
        ],
        accounts: [
          {
            id: 1,
            siteId: 1,
            username: 'remote-user',
            accessToken: 'remote-session',
            apiToken: null,
            oauthProvider: null,
            oauthAccountKey: null,
            oauthProjectId: null,
            balance: 0,
            balanceUsed: 0,
            quota: 0,
            unitCost: null,
            valueScore: 0,
            status: 'active',
            isPinned: false,
            sortOrder: 0,
            checkinEnabled: false,
            lastCheckinAt: null,
            lastBalanceRefresh: null,
            extraConfig: null,
            createdAt: '2026-03-20T00:00:00.000Z',
            updatedAt: '2026-03-20T00:00:00.000Z',
          },
        ],
        accountTokens: [],
        tokenRoutes: [],
        routeChannels: [],
        routeGroupSources: [],
      },
    };
    fetchSpy.mockResolvedValue(new Response(JSON.stringify(remotePayload), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    await db.insert(schema.settings).values({
      key: 'backup_webdav_config_v1',
      value: JSON.stringify({
        enabled: true,
        fileUrl: 'https://dav.example.com/backups/metapi-all.json',
        username: 'alice',
        password: 'secret-pass',
        exportType: 'all',
        autoSyncEnabled: false,
        autoSyncCron: '0 * * * *',
      }),
    }).run();

    const result = await backupService.importBackupFromWebdav({
      fileUrl: 'https://dav.example.com/backups/metapi-all.json', username: 'alice', exportType: 'all',
    });

    expect(result.success).toBe(true);
    expect(result.sections.accounts).toBe(true);
    const sites = await db.select().from(schema.sites).all();
    const accounts = await db.select().from(schema.accounts).all();
    expect(sites).toHaveLength(1);
    expect(accounts).toHaveLength(1);
    expect(accounts[0].username).toBe('remote-user');
    expect(fetchSpy).toHaveBeenCalledWith(
      'https://dav.example.com/backups/metapi-all.json',
      expect.objectContaining({
        method: 'GET',
      }),
    );

    fetchSpy.mockRestore();
  });

  it('times out stalled webdav export requests', async () => {
    vi.useFakeTimers();
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockImplementation((_, init) => {
      const signal = init?.signal as AbortSignal | undefined;
      if (!signal) {
        return Promise.reject(new Error('missing abort signal')) as Promise<Response>;
      }
      return new Promise<Response>((_, reject) => {
        signal.addEventListener('abort', () => {
          reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
        }, { once: true });
      });
    });

    try {
      await db.insert(schema.settings).values({
        key: 'backup_webdav_config_v1',
        value: JSON.stringify({
          enabled: true,
          fileUrl: 'https://dav.example.com/backups/metapi.json',
          username: 'alice',
          password: 'secret-pass',
          exportType: 'all',
          autoSyncEnabled: false,
          autoSyncCron: '0 */6 * * *',
        }),
      }).run();

      const exportAssertion = expect(backupService.exportBackupToWebdav()).rejects.toThrow('WebDAV 请求超时');
      await vi.advanceTimersByTimeAsync(16_000);
      await exportAssertion;
    } finally {
      fetchSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it('times out stalled webdav import requests', async () => {
    vi.useFakeTimers();
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockImplementation((_, init) => {
      const signal = init?.signal as AbortSignal | undefined;
      if (!signal) {
        return Promise.reject(new Error('missing abort signal')) as Promise<Response>;
      }
      return new Promise<Response>((_, reject) => {
        signal.addEventListener('abort', () => {
          reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
        }, { once: true });
      });
    });

    try {
      await db.insert(schema.settings).values({
        key: 'backup_webdav_config_v1',
        value: JSON.stringify({
          enabled: true,
          fileUrl: 'https://dav.example.com/backups/metapi.json',
          username: 'alice',
          password: 'secret-pass',
          exportType: 'all',
          autoSyncEnabled: false,
          autoSyncCron: '0 */6 * * *',
        }),
      }).run();

      const importAssertion = expect(backupService.importBackupFromWebdav({
        fileUrl: 'https://dav.example.com/backups/metapi.json', username: 'alice', exportType: 'all',
      })).rejects.toThrow('WebDAV 请求超时');
      await vi.advanceTimersByTimeAsync(16_000);
      await importAssertion;
    } finally {
      fetchSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it('连不上 WebDAV 服务器时说明原因，并记到同步状态里', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(
      Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }),
    );
    try {
      await db.insert(schema.settings).values({
        key: 'backup_webdav_config_v1',
        value: JSON.stringify({
          enabled: true,
          fileUrl: 'https://dav.example.com/backups/metapi.json',
          username: 'alice',
          password: 'secret-pass',
          exportType: 'all',
          autoSyncEnabled: false,
          autoSyncCron: '0 */6 * * *',
        }),
      }).run();

      const reason = '连不上 WebDAV 服务器（ECONNREFUSED），请检查地址和网络';
      await expect(backupService.exportBackupToWebdav()).rejects.toThrow(reason);
      expect((await backupService.getBackupWebdavConfig()).state.lastError).toBe(reason);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('does not schedule malformed imported webdav config', async () => {
    const cronModule = await import('node-cron');
    const scheduleSpy = vi.spyOn(cronModule.default, 'schedule');
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => { });

    try {
      await db.insert(schema.settings).values({
        key: 'backup_webdav_config_v1',
        value: JSON.stringify({
          enabled: true,
          fileUrl: 'not-a-valid-url',
          username: 'alice',
          password: 'secret-pass',
          exportType: 'all',
          autoSyncEnabled: true,
          autoSyncCron: '0 */6 * * *',
        }),
      }).run();

      await expect(backupService.reloadBackupWebdavScheduler()).resolves.toBeUndefined();
      expect(scheduleSpy).not.toHaveBeenCalled();
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('invalid config'));
    } finally {
      backupService.__resetBackupWebdavSchedulerForTests();
      scheduleSpy.mockRestore();
      warnSpy.mockRestore();
    }
  });

  it('rejects oversized siteApiEndpoints urls in backup validation', async () => {
    const { validateBackupAccountsSection } = await import('./backupValidation.js');
    const oversizedUrl = `https://api.example.com/${'a'.repeat(10_000)}`;
    expect(() => validateBackupAccountsSection({
      siteApiEndpoints: [{ id: 1, siteId: 1, url: oversizedUrl }],
    })).toThrow();
  });

  it('导入账号段后排入模型刷新与路由重建，仅导入设置时不触发', async () => {
    await backupService.importBackup({
      version: '2.1',
      timestamp: Date.now(),
      preferences: { settings: [{ key: 'checkin_cron', value: '0 8 * * *' }] },
    });
    expect(queueRefreshSpy).not.toHaveBeenCalled();

    await backupService.importBackup({
      version: '2.1',
      timestamp: Date.now(),
      accounts: {
        sites: [{ id: 1, name: 'relay', url: 'https://relay.example.test', platform: 'new-api', status: 'active' }],
        accounts: [{ id: 1, siteId: 1, username: 'u1', accessToken: '', apiToken: 'sk-test', status: 'active' }],
        accountTokens: [],
        tokenRoutes: [],
        routeChannels: [],
      },
    });
    expect(queueRefreshSpy).toHaveBeenCalledTimes(1);
  });
});
