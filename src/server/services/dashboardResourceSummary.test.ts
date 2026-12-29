import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

type Database = typeof import('../db/index.js');
let db: Database['db'];
let schema: Database['schema'];
let app: FastifyInstance;
let service: typeof import('./dashboardResourceSummary.js');
let routing: typeof import('./tokenRouter.js');
beforeAll(async () => {
  process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'metapi-resource-counts-'));
  await import('../db/migrate.js');
  ({ db, schema } = await import('../db/index.js'));
  service = await import('./dashboardResourceSummary.js');
  routing = await import('./tokenRouter.js');
  app = Fastify();
  await app.register((await import('../trpc/index.js')).registerAdminRpc);
});
beforeEach(async () => {
  for (const table of [schema.proxyLogs, schema.siteDayUsage, schema.insightDayUsage, schema.downstreamApiKeys, schema.routeGroupSources, schema.routeChannels, schema.tokenRoutes, schema.tokenModelAvailability, schema.modelAvailability, schema.accountTokens, schema.accounts, schema.sites]) await db.delete(table).run();
  routing.invalidateTokenRouterCache();
});
afterAll(async () => { await app.close(); delete process.env.DATA_DIR; });

it('counts exactly the connected marketplace without shipping catalogs or scanning usage logs', async () => {
  const site = await db.insert(schema.sites).values({ name: 'Count site', url: 'https://counts.invalid', platform: 'new-api', status: 'active' }).returning().get();
  const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'test', status: 'active' }).returning().get();
  const disabled = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'test', status: 'disabled' }).returning().get();
  await db.insert(schema.modelAvailability).values([
    { accountId: account.id, modelName: 'shared', available: true },
    { accountId: account.id, modelName: 'account-only', available: true },
    { accountId: account.id, modelName: 'unavailable', available: false },
    { accountId: disabled.id, modelName: 'disabled', available: true },
  ]).run();
  const tokens = await db.insert(schema.accountTokens).values([
    { accountId: account.id, name: 'ready', token: 'test', enabled: true, valueStatus: 'ready' },
    { accountId: account.id, name: 'missing', token: '', enabled: true, valueStatus: 'missing' },
  ]).returning().all();
  await db.insert(schema.tokenModelAvailability).values([
    { tokenId: tokens[0]!.id, modelName: 'shared', available: true },
    { tokenId: tokens[0]!.id, modelName: 'token-only', available: true },
    { tokenId: tokens[1]!.id, modelName: 'missing-token', available: true },
  ]).run();
  await db.insert(schema.tokenRoutes).values({ modelPattern: 'disabled-route', enabled: false }).run();
  const response = await app.inject({ method: 'GET', url: '/api/trpc/dashboard.counts' });
  const marketplace = await app.inject({ method: 'GET', url: '/api/trpc/catalog.models?input=%7B%7D' });
  expect(response.json().result.data).toEqual({ sites: 1, models: 3, routes: 1 });
  // 目录也展示已停用、令牌缺失和不可用的模型。轻量计数仍只包括已连接模型。
  expect(marketplace.json().result.data.models).toHaveLength(6);
  expect(response.body.length).toBeLessThan(100);
});

it('keeps route availability and model/site counts equivalent across all/account/oauth scopes', async () => {
  const site = await db.insert(schema.sites).values({ name: 'Scope site', url: 'https://scopes.invalid', platform: 'new-api', status: 'active' }).returning().get();
  const accounts = await db.insert(schema.accounts).values([
    { siteId: site.id, username: 'account', accessToken: 'test', apiToken: 'sk-test', status: 'active' },
    { siteId: site.id, username: 'oauth', accessToken: 'test', apiToken: 'sk-test', status: 'active', extraConfig: JSON.stringify({ oauth: { provider: 'codex' } }) },
  ]).returning().all();
  await db.insert(schema.modelAvailability).values(accounts.map((account, index) => ({ accountId: account.id, modelName: `model-${index}`, available: true }))).run();
  const routes = await db.insert(schema.tokenRoutes).values([
    { modelPattern: 'model-0', enabled: true }, { modelPattern: 'model-1', enabled: true },
    { modelPattern: 'disabled', enabled: false }, { modelPattern: 'no-channel', enabled: true },
    { modelPattern: 'group', routeMode: 'explicit_group', enabled: true },
  ]).returning().all();
  await db.insert(schema.routeChannels).values([
    { routeId: routes[0]!.id, accountId: accounts[0]!.id, enabled: true },
    { routeId: routes[1]!.id, accountId: accounts[1]!.id, enabled: true },
    { routeId: routes[2]!.id, accountId: accounts[0]!.id, enabled: true },
  ]).run();
  await db.insert(schema.routeGroupSources).values([
    { groupRouteId: routes[4]!.id, sourceRouteId: routes[0]!.id },
    { groupRouteId: routes[4]!.id, sourceRouteId: routes[1]!.id },
    { groupRouteId: routes[4]!.id, sourceRouteId: routes[2]!.id },
  ]).run();
  const allRoutes = (await app.inject({ method: 'GET', url: '/api/trpc/routes.list' })).json().result.data;
  const decisions = (await app.inject({ method: 'POST', url: '/api/trpc/routes.decisions', payload: { routeIds: routes.map((route) => route.id) } })).json().result.data.decisions;
  const { getOauthInfoFromAccount } = await import('./oauth/oauthAccount.js');
  expect(getOauthInfoFromAccount(accounts[1]!)).toBeTruthy();
  for (const scope of ['all', 'account', 'oauth'] as const) {
    const ids = new Set(accounts.filter((account) => scope === 'all' || (scope === 'oauth') === !!getOauthInfoFromAccount(account)).map((account) => account.id));
    const visible = allRoutes.filter((route: any) => scope === 'all' || route.channels.some((channel: any) => ids.has(channel.accountId)));
    const ready = visible.filter((route: any) => route.enabled && decisions[String(route.id)]?.candidates.some((candidate: any) => candidate.eligible && candidate.probability > 0 && route.channels.some((channel: any) => channel.id === candidate.channelId && ids.has(channel.accountId))));
    const summary = await service.readDashboardResourceSummary(scope);
    expect(summary.totalRoutes).toBe(visible.length);
    expect(summary.readyRoutes).toBe(ready.length);
    expect(summary.totalModels).toBe(scope === 'all' ? 2 : 1);
    expect(summary.siteModelCounts[String(site.id)]).toBe(scope === 'all' ? 2 : 1);
  }
  expect((await app.inject({ method: 'GET', url: '/api/trpc/dashboard.resources?input=%7B%22scope%22%3A%22invalid%22%7D' })).statusCode).toBe(400);
});

it('日志、站点历史统计、每日用量或密钥用量任一有记录，就算调用过', async () => {
  const hasCalls = async () => (await service.readDashboardResourceSummary('all')).hasCalls;
  const site = await db.insert(schema.sites).values({ name: 'Used site', url: 'https://used.invalid', platform: 'new-api', status: 'active' }).returning().get();
  await db.insert(schema.downstreamApiKeys).values({ name: 'unused', key: 'sk-unused' }).run();
  await db.insert(schema.siteDayUsage).values({ localDay: '2026-01-01', siteId: site.id }).run();
  expect(await hasCalls()).toBe(false);

  await db.insert(schema.proxyLogs).values({ status: 'success', createdAt: '2026-01-01 00:00:00' }).run();
  expect(await hasCalls()).toBe(true);
  await db.delete(schema.proxyLogs).run();
  expect(await hasCalls()).toBe(false);

  await db.update(schema.siteDayUsage).set({ totalCalls: 3 }).run();
  expect(await hasCalls()).toBe(true);
  // 站点删除后历史统计跟着删除，每日用量保留。
  await db.delete(schema.sites).run();
  expect(await hasCalls()).toBe(false);
  await db.insert(schema.insightDayUsage).values({ localDay: '2026-01-01', model: 'demo-model' }).run();
  expect(await hasCalls()).toBe(false);
  await db.update(schema.insightDayUsage).set({ failedCount: 1 }).run();
  expect(await hasCalls()).toBe(true);
  await db.delete(schema.insightDayUsage).run();

  await db.update(schema.downstreamApiKeys).set({ usedRequests: 2 }).run();
  expect(await hasCalls()).toBe(true);
});
