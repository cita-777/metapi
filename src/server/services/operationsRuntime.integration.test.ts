/// <reference lib="es2024.promise" />
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq, sql } from 'drizzle-orm';
import { beforeAll, beforeEach, afterAll, describe, expect, it, vi } from 'vitest';
const effects = vi.hoisted(() => ({ checkin:vi.fn(), balance:vi.fn(), cleanup:vi.fn() }));
vi.mock('./checkinScheduler.js',()=>({updateCheckinSchedule:effects.checkin,updateBalanceRefreshCron:effects.balance,updateLogCleanupSettings:effects.cleanup}));
vi.mock('./modelAvailabilityProbeService.js',()=>({startModelAvailabilityProbeScheduler:vi.fn(),stopModelAvailabilityProbeScheduler:vi.fn()}));
vi.mock('./routeRefreshWorkflow.js', () => ({
  refreshModelsAndRebuildRoutes: vi.fn(),
  rebuildRoutesOnly: vi.fn(),
  queueModelRefreshAndRouteRebuild: vi.fn(() => ({ task: { id: 'fixture-refresh' }, reused: true })),
}));
let database: typeof import('../db/index.js');
let config: typeof import('../config.js')['config'];
let runtime: typeof import('./runtimeSettingsService.js');
let backup: typeof import('./backupService.js');
const baseline: {config?:typeof config} = {};
const originalDataDir = process.env.DATA_DIR;
beforeAll(async()=>{
  process.env.DATA_DIR=mkdtempSync(join(tmpdir(),'metapi-operations-runtime-'));
  await import('../db/migrate.js'); database=await import('../db/index.js'); config=(await import('../config.js')).config; runtime=await import('./runtimeSettingsService.js'); backup=await import('./backupService.js'); baseline.config=structuredClone(config);
});
beforeEach(async()=>{
  const {db,schema}=database;
  await db.run(sql`DROP TRIGGER IF EXISTS fail_settings`); await db.delete(schema.settings).run(); await db.delete(schema.events).run(); await db.delete(schema.accounts).run(); await db.delete(schema.sites).run();
  Object.assign(config,structuredClone(baseline.config)); effects.checkin.mockReset();effects.balance.mockReset();effects.cleanup.mockReset(); await runtime.retryPendingRuntimeSettings();
});
afterAll(()=>{if(originalDataDir===undefined){delete process.env.DATA_DIR;return;}process.env.DATA_DIR=originalDataDir;});

describe('operations runtime persistence',()=>{
  it('按每美元人民币设置折算汇率，偏好备份往返，旧偏好恢复默认值', async () => {
    expect(config.balanceCnyPerUsd).toBe(7);
    for (const value of [0, -1, 0.99, 100.01, Infinity, NaN, null, '7']) {
      await expect(runtime.saveRuntimeSettings({ balanceCnyPerUsd: value }, '')).rejects.toThrow();
    }
    for (const value of [1, 100, 7.25]) {
      expect(await runtime.saveRuntimeSettings({ balanceCnyPerUsd: value }, '')).toMatchObject({ balanceCnyPerUsd: value });
    }
    const saved = await backup.exportBackup('preferences');
    if (!('preferences' in saved)) throw new Error('缺少偏好备份');
    expect(saved.preferences.settings).toContainEqual({ key: 'balance_cny_per_usd', value: 7.25 });
    const restore = async (settings: typeof saved.preferences.settings) => backup.importBackup({ ...saved, preferences: { settings } });
    await expect(restore([{ key: 'balance_cny_per_usd', value: 0 }])).rejects.toThrow('每 1 美元兑换人民币');
    expect(config.balanceCnyPerUsd).toBe(7.25);
    await restore([]);
    expect(config.balanceCnyPerUsd).toBe(7);
    expect((await runtime.readRuntimeSettings()).persistedValues.balanceCnyPerUsd).toBe(7);
    await restore(saved.preferences.settings);
    expect(config.balanceCnyPerUsd).toBe(7.25);
  });

  it('records the UTC time of the runtime settings update', async ({ onTestFinished }) => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2012-03-04T05:06:07.890Z') });
    onTestFinished(() => { vi.useRealTimers(); });

    await runtime.saveRuntimeSettings({ workspaceName: 'lab' }, '127.0.0.1');

    expect(await database.db.select().from(database.schema.events).all()).toMatchObject([
      { title: '运行时设置已更新', createdAt: '2012-03-04 05:06:07' },
    ]);
  });

  it('validates the complete patch before writing or applying any field',async()=>{
    await expect(runtime.saveRuntimeSettings({workspaceName:'changed',proxyGlobalConcurrencyLimit:-1},'127.0.0.1')).rejects.toThrow();
    expect(config.workspaceName).toBe('Metapi'); expect(await database.db.select().from(database.schema.settings).all()).toHaveLength(0); expect(effects.checkin).not.toHaveBeenCalled();
  });
  it('rolls back every setting and preserves config when a later database write fails',async()=>{
    await database.db.run(sql`CREATE TRIGGER fail_settings BEFORE INSERT ON settings WHEN NEW.key = 'notify_errors' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
    await expect(runtime.saveRuntimeSettings({workspaceName:'changed',notifyErrors:false},'127.0.0.1')).rejects.toThrow();
    expect(config.workspaceName).toBe('Metapi'); expect(config.notifyErrors).toBe(true); expect(await database.db.select().from(database.schema.settings).all()).toHaveLength(0);
  });
  it('reports committed settings with pending runtime effects and allows retry',async()=>{
    effects.checkin.mockImplementationOnce(()=>{throw new Error('scheduler failed');});
    const result=await runtime.saveRuntimeSettings({checkinEnabled:false,checkinCron:'0 9 * * *',workspaceName:'lab'},'127.0.0.1');
    expect(result.success).toBe(false); expect(result.application.pendingFields).toEqual(['checkinEnabled','checkinCron']);expect(effects.checkin).toHaveBeenCalledTimes(1);
    expect(result.persistedValues).toMatchObject({checkinEnabled:false,workspaceName:'lab'}); expect(result.effectiveValues.checkinEnabled).toBe(null);
    expect((await runtime.retryPendingRuntimeSettings()).pendingFields).toEqual([]);
  });

  it('共用的路由重建等待到期后保留待生效字段，后续设置仍能保存', async ({ onTestFinished }) => {
    const tasks = await import('./backgroundTaskService.js');
    const gate = Promise.withResolvers<void>();
    vi.useFakeTimers();
    onTestFinished(() => {
      gate.resolve();
      vi.useRealTimers();
    });
    const dedupeKey = 'refresh-models-and-rebuild-routes';
    const { task } = tasks.startBackgroundTask({ type: 'route', title: '重建路由', dedupeKey, keepMs: 60_000 }, () => gate.promise);
    const first = runtime.saveRuntimeSettings({ globalAllowedModels: ['model-alpha'] }, '');
    const next = runtime.saveRuntimeSettings({ workspaceName: 'lab' }, '');
    await vi.advanceTimersByTimeAsync(59_999);
    expect(tasks.__getBackgroundTaskSubscriberCountForTests()).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(await first).toMatchObject({ application: { state: 'pending', pendingFields: ['globalAllowedModels'] } });
    expect(await next).toMatchObject({ persistedValues: { workspaceName: 'lab' }, pendingFields: ['globalAllowedModels'] });
    expect(tasks.getRunningTaskByDedupeKey(dedupeKey)?.id).toBe(task.id);
    gate.resolve();
    expect((await tasks.waitForBackgroundTaskCompletion(task.id))?.status).toBe('succeeded');
  });
  it('hydrates all new fields from persisted values and applies the same values from a backup',async()=>{
    const fields={workspaceName:'science',balanceCnyPerUsd:7.35,checkinEnabled:false,notifyEnabled:false,notifyErrors:false,notifyBalance:true,notifyBalanceThresholdUsd:2.5,proxyRequestTimeoutSec:30,proxyGlobalConcurrencyLimit:3,proxyMaxChannelAttempts:1,defaultRoutePreset:'cost'};
    await runtime.saveRuntimeSettings(fields,'127.0.0.1');const saved=await backup.exportBackup('preferences');
    Object.assign(config,structuredClone(baseline.config));const hydration=await import('../runtimeSettingsHydration.js');
    const rows:Array<{key:string;value:string}>=await database.db.select().from(database.schema.settings).all();hydration.applyRuntimeSettings(new Map(rows.map((row)=>[row.key,row.value])));expect(config).toMatchObject(fields);
    Object.assign(config,structuredClone(baseline.config)); const result=await backup.importBackup(saved as unknown as Record<string,unknown>);expect(result.outcome).toBe('complete');expect(config).toMatchObject(fields);
  });
  it('协议选路与端点回退独立持久化，启动、备份和恢复默认都走同一注册表', async () => {
    const { db, schema } = database;
    const { applyRuntimeSettings } = await import('../runtimeSettingsHydration.js');
    const { readProtocolRoutingMode } = await import('./channelProtocolSupport.js');
    const fields = { protocolRoutingMode: 'strict', disableCrossProtocolFallback: true };
    const result = await runtime.saveRuntimeSettings(fields, '127.0.0.1');
    expect(result).toMatchObject({
      ...fields, success: true, restartRequired: false, persistedValues: fields, effectiveValues: fields,
    });
    expect((await db.select().from(schema.events).get()).message).toContain('协议选路');
    const saved = await backup.exportBackup('preferences');
    expect(saved.preferences?.settings).toContainEqual({ key: 'protocol_routing_mode', value: 'strict' });
    const rows: Array<{ key: string; value: string }> = await db.select().from(schema.settings).all();
    Object.assign(config, structuredClone(baseline.config));
    applyRuntimeSettings(new Map(rows.map(({ key, value }) => [key, value])));
    expect(readProtocolRoutingMode()).toBe('strict');

    await runtime.saveRuntimeSettings({ protocolRoutingMode: 'default' }, '127.0.0.1');
    expect(readProtocolRoutingMode()).toBe('default');
    expect(config.disableCrossProtocolFallback).toBe(true);
    await backup.importBackup({ ...saved });
    expect(readProtocolRoutingMode()).toBe('strict');
    await runtime.saveRuntimeSettings({ disableCrossProtocolFallback: false }, '127.0.0.1');
    expect(await runtime.readRuntimeSettings()).toMatchObject({
      protocolRoutingMode: 'strict', persistedValues: { protocolRoutingMode: 'strict', disableCrossProtocolFallback: false },
    });
    const preferences = (settings: Array<{ key: string; value: unknown }>) =>
      backup.importBackup({ ...saved, preferences: { settings } });
    await preferences([{ key: 'workspace_name', value: 'legacy' }]);
    expect(readProtocolRoutingMode()).toBe('strict');
    await expect(preferences([{ key: 'protocol_routing_mode', value: 'bad' }])).rejects.toMatchObject({ statusCode: 400 });
    expect(await runtime.readRuntimeSettings()).toMatchObject({
      protocolRoutingMode: 'strict', persistedValues: { protocolRoutingMode: 'strict' },
    });
  });
  it('retains every pending field when successive changes to the same runtime group fail', async () => {
    effects.checkin.mockImplementation(() => { throw new Error('scheduler unavailable'); });
    await runtime.saveRuntimeSettings({ checkinEnabled: false }, '127.0.0.1');
    const next = await runtime.saveRuntimeSettings({ checkinCron: '0 10 * * *' }, '127.0.0.1');
    expect(next.pendingFields).toEqual(['checkinEnabled', 'checkinCron']);
    expect(next.effectiveValues).toMatchObject({ checkinEnabled: null, checkinCron: null });
    expect((await runtime.retryPendingRuntimeSettings()).success).toBe(false);
    effects.checkin.mockReset();
    expect((await runtime.retryPendingRuntimeSettings()).pendingFields).toEqual([]);
  });
  it('advances restored credential generations and rejects a health result from the replaced account', async () => {
    const { db, schema } = database;
    await db.insert(schema.sites).values({ id: 1, name: 'source', url: 'https://source.example', platform: 'new-api' }).run();
    await db.insert(schema.accounts).values({ id: 1, siteId: 1, accessToken: 'old-session', identityRevision: 4 }).run();
    await db.insert(schema.accountTokens).values({ id: 1, accountId: 1, token: 'old-api', name: 'default', accountIdentityRevision: 4, isDefault: true }).run();
    const exported = await backup.exportBackup('accounts');
    exported.accounts!.accounts[0].accessToken = 'restored-session';
    exported.accounts!.accounts[0].identityRevision = 1;
    exported.accounts!.accountTokens[0].accountIdentityRevision = 1;
    await backup.importBackup(exported as unknown as Record<string, unknown>);
    expect(await db.select().from(schema.accounts).get()).toMatchObject({ identityRevision: 5, accessToken: 'restored-session' });
    expect(await db.select().from(schema.accountTokens).get()).toMatchObject({ accountIdentityRevision: 5, revision: 2 });
    const staleTokenUpdate = await db.update(schema.accountTokens).set({ token: 'late-token' }).where(eq(schema.accountTokens.revision, 1)).run();
    expect(staleTokenUpdate.changes).toBe(0);
    const health = await import('./accountHealthService.js');
    expect(await health.setAccountRuntimeHealth(1, { state: 'unhealthy', expectedIdentityRevision: 4 })).toBeNull();
    expect((await db.select().from(schema.accounts).get()).extraConfig).toBeNull();
  });
  it('restores a disabled historical token association but rejects enabling that mismatched association', async () => {
    const { db, schema } = database;
    await db.insert(schema.sites).values({ id: 1, name: 'source', url: 'https://source.example', platform: 'new-api' }).run();
    await db.insert(schema.accounts).values([{ id: 1, siteId: 1, accessToken: 'source' }, { id: 2, siteId: 1, accessToken: 'target' }]).run();
    await db.insert(schema.accountTokens).values({ id: 1, accountId: 2, name: 'moved', token: 'target-token' }).run();
    await db.insert(schema.tokenRoutes).values({ id: 2, modelPattern: 'moved-model' }).run();
    await db.insert(schema.routeChannels).values({ id: 2, routeId: 2, accountId: 1, tokenId: 1, enabled: false }).run();
    const exported = await backup.exportBackup('accounts');
    expect((await backup.importBackup(exported as unknown as Record<string, unknown>)).success).toBe(true);
    expect(await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, 2)).get()).toMatchObject({ enabled: false, accountId: 1, tokenId: 1 });
    exported.accounts!.routeChannels.find((row) => row.id === 2)!.enabled = true;
    await expect(backup.importBackup(exported as unknown as Record<string, unknown>)).rejects.toMatchObject({ statusCode: 400, result: { committedSections: [] } });
  });
  it('rejects invalid preferences before changing accounts, then reports a database partial commit',async()=>{
    const payload={version:'2.1',timestamp:Date.now(),accounts:{sites:[{id:101,name:'imported',url:'https://imported.example',platform:'new-api'}],accounts:[],accountTokens:[],tokenRoutes:[],routeChannels:[],routeGroupSources:[]},preferences:{settings:[{key:'proxy_global_concurrency_limit',value:-1}]}};
    await expect(backup.importBackup(payload)).rejects.toMatchObject({statusCode:400,result:{committedSections:[]}});expect(await database.db.select().from(database.schema.sites).all()).toHaveLength(0);
    payload.preferences.settings=[{key:'notify_errors',value:0}];
    await database.db.run(sql`CREATE TRIGGER fail_settings BEFORE INSERT ON settings WHEN NEW.key = 'workspace_name' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
    const valid={...payload,preferences:{settings:[{key:'workspace_name',value:'new-name'}]}};
    await expect(backup.importBackup(valid)).rejects.toMatchObject({statusCode:500,result:{outcome:'partial',committedSections:['accounts'],sectionResults:{accounts:'committed',preferences:'failed'}}});
    expect(await database.db.select().from(database.schema.sites).where(eq(database.schema.sites.id,101)).get()).toMatchObject({name:'imported'});
  });
  it('roundtrips V2 identity policy, routing configuration, and OAuth unit configuration without rewriting history',async()=>{
    const {db,schema}=database;
    await db.insert(schema.sites).values({id:1,name:'source',url:'https://source.example',platform:'new-api',maxConcurrency:4}).run();
    await db.insert(schema.accounts).values({id:1,siteId:1,identityRevision:3,accessToken:'session',extraConfig:JSON.stringify({displayName:'friendly',note:'keep'})}).run();
    await db.insert(schema.accountTokens).values({id:1,accountId:1,name:'quarantined',token:'old-token',revision:2,accountIdentityRevision:1,identityStatus:'quarantined',modelAllowlist:JSON.stringify(['model-one']),enabled:false,isDefault:false}).run();
    const routingConfig=JSON.stringify({version:1,preset:'cost',weights:{baseWeightFactor:0.5,valueScoreFactor:0.5,costWeight:1,balanceWeight:0,usageWeight:0}});
    await db.insert(schema.tokenRoutes).values({id:1,modelPattern:'model-one',routingConfig}).run();
    await db.insert(schema.oauthRouteUnits).values([
      {id:1,siteId:1,provider:'codex',name:'sticky',strategy:'stick_until_unavailable'},
      {id:2,siteId:1,provider:'codex',name:'rotating',strategy:'round_robin'},
    ]).run();
    await db.insert(schema.oauthRouteUnitMembers).values({id:1,unitId:1,accountId:1,sortOrder:2}).run();
    await db.insert(schema.routeChannels).values({id:1,routeId:1,accountId:1,tokenId:1,sortOrder:7,enabled:false,oauthRouteUnitId:1}).run();
    await db.insert(schema.resourceIdentityOperations).values({operationKey:'test-operation',resourceType:'account',resourceId:1,expectedRevision:2,beforeIdentity:'{}',afterIdentity:'{}',result:'{}'}).run();
    const identitySnapshot=JSON.stringify({version:1,accountId:1,accountName:'old-name',siteId:8,siteName:'old-site',accountIdentityRevision:1});
    await db.insert(schema.checkinLogs).values({accountId:1,status:'success',identitySnapshot}).run();
    const errorMessage = '[wire:1|chat|sse|timeout|/v1/responses,sse,] [downstream:/v1/chat/completions]';
    await db.insert(schema.proxyLogs).values({accountId:1,errorMessage,status:'failed',accessTypeSnapshot:'account',terminationReason:'timeout',sourceSnapshot:'{"version":1}',isStream:true,firstByteLatencyMs:30}).run();
    await db.insert(schema.insightDayUsage).values({localDay:'2026-12-01',model:'model-one',accessType:'account',successCount:4}).run();
    const exported=await backup.exportBackup('accounts');const result=await backup.importBackup(exported as unknown as Record<string,unknown>);expect(result.success).toBe(true);
    expect(result.routeRefresh).toEqual({ taskId: 'fixture-refresh', reused: true });
    expect(await db.select().from(schema.accountTokens).get()).toMatchObject({revision:2,accountIdentityRevision:1,identityStatus:'quarantined',enabled:false,isDefault:false,modelAllowlist:'["model-one"]'});
    expect(await db.select().from(schema.accounts).get()).toMatchObject({identityRevision:3});expect(await db.select().from(schema.tokenRoutes).get()).toMatchObject({routingConfig});expect(await db.select().from(schema.routeChannels).get()).toMatchObject({sortOrder:7,oauthRouteUnitId:1,enabled:false});
    expect(await db.select().from(schema.oauthRouteUnits).orderBy(schema.oauthRouteUnits.id).all()).toMatchObject([
      {id:1,strategy:'stick_until_unavailable'}, {id:2,strategy:'round_robin'},
    ]);
    expect(await db.select().from(schema.oauthRouteUnitMembers).get()).toMatchObject({unitId:1,accountId:1,sortOrder:2});expect(await db.select().from(schema.resourceIdentityOperations).get()).toMatchObject({operationKey:'test-operation'});
    expect(await db.select().from(schema.checkinLogs).get()).toMatchObject({identitySnapshot});expect(await db.select().from(schema.proxyLogs).get()).toMatchObject({errorMessage,terminationReason:'timeout',accessTypeSnapshot:'account',isStream:true,firstByteLatencyMs:30,sourceSnapshot:'{"version":1}'});expect(await db.select().from(schema.insightDayUsage).get()).toMatchObject({successCount:4});
  });

});
