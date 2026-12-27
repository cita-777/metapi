import { useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { EMPTY_DOWNSTREAM_ROUTING_POLICY } from '../../services/downstreamPolicyTypes.js';
import Database from 'better-sqlite3';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { afterAll, beforeAll, beforeEach, expect, it, vi } from 'vitest';

const refresh = vi.hoisted(() => vi.fn());
vi.mock('../../services/routeRefreshWorkflow.js', () => ({ refreshModelsAndRebuildRoutes: refresh }));

const harness = useProxyConformance();
const upstream = Fastify({ forceCloseConnections: true });
const flash = 'gemini-2.5-flash';
const pro = 'gemini-2.5-pro';
const nativeModel = { name: 'models/' + flash, supportedGenerationMethods: ['generateContent'] };
const nativeList = vi.fn();
let url: string;

beforeAll(async () => {
  upstream.get('/:site/v1beta/models', (_request, reply) => reply.code(nativeList()).send({ models: [nativeModel] }));
  url = await upstream.listen({ host: '127.0.0.1', port: 0 });
});
afterAll(() => upstream.close());
beforeEach(() => {
  refresh.mockReset();
  nativeList.mockReset().mockReturnValue(200);
});

async function manualRoute(platform: string, sources = [flash], supportedModels: string[] = []) {
  const { db, schema } = await import('../../db/index.js');
  const { invalidateTokenRouterCache } = await import('../../services/tokenRouter.js');
  const channels = sources.map((sourceModel, index) => ({ url: url + '/' + index, sourceModel }));
  const { key, channelIds } = await harness.fixture(platform, channels, 'gemini-*');
  await db.update(schema.tokenRoutes).set({ displayName: null }).run();
  await db.update(schema.downstreamApiKeys).set({ supportedModels: JSON.stringify(supportedModels) })
    .where(eq(schema.downstreamApiKeys.id, key.id)).run();
  const list = (query = '', headers = {}) => fetch(harness.address + '/v1beta/models' + query, {
    headers: { 'x-goog-api-key': key.key, ...headers },
  });
  const updateRoute = async (values: { enabled?: boolean; displayName?: string }) => {
    await db.update(schema.tokenRoutes).set(values).run();
    invalidateTokenRouterCache();
  };
  const allowRouteOnly = async () => {
    const route = await db.select().from(schema.tokenRoutes).get();
    await db.update(schema.downstreamApiKeys).set({ allowedRouteIds: JSON.stringify([route.id]) })
      .where(eq(schema.downstreamApiKeys.id, key.id)).run();
  };
  return { db, schema, channelIds, list, updateRoute, allowRouteOnly };
}

it.each(['gemini', 'new-api'])('%s 没有发现记录时用通配路由下的具体通道模型列出首页', async (platform) => {
  const { list } = await manualRoute(platform);
  const response = await list();
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual({
    models: [platform === 'gemini' ? nativeModel : { name: 'models/' + flash, displayName: flash }],
  });
  expect(nativeList).toHaveBeenCalledTimes(platform === 'gemini' ? 1 : 0);
  expect(refresh).not.toHaveBeenCalled();
});

it('通道来源模型逐个核对密钥权限', async () => {
  const { list } = await manualRoute('new-api', [flash, pro], ['gemini-*-pro']);
  expect(await (await list()).json()).toEqual({ models: [{ name: 'models/' + pro, displayName: pro }] });
  expect(refresh).not.toHaveBeenCalled();
});

it('仅按路由授权时批量核对权限，只列出授权的路由名称', async () => {
  const sources = Array.from({ length: 12 }, (_, index) => 'gemini-model-' + index);
  const { list, updateRoute, allowRouteOnly } = await manualRoute('new-api', sources);
  await updateRoute({ displayName: 'public' });
  await allowRouteOnly();
  const queries = vi.spyOn(Database.prototype, 'prepare');
  try {
    expect(await (await list()).json()).toEqual({ models: [{ name: 'models/public', displayName: 'public' }] });
    expect(queries.mock.calls.filter(([sql]) => /^select .*from "token_routes"/i.test(sql)).length).toBeLessThanOrEqual(3);
  } finally { queries.mockRestore(); }
});

it('本地目录排除禁用通道、非具体名称、搜索伪模型和不能作为下游请求的上游名', async () => {
  const { db, schema, channelIds, list } = await manualRoute('new-api', [flash, pro, 'gemini-*', 'internal-only', '__search']);
  await db.update(schema.tokenRoutes).set({ modelPattern: '*', modelMapping: JSON.stringify({ 'internal-only': 'missing' }) }).run();
  await db.update(schema.routeChannels).set({ enabled: false }).where(eq(schema.routeChannels.id, channelIds[1])).run();
  const { geminiListCandidates } = await import('../surfaces/geminiModelList.js');
  expect(await geminiListCandidates(EMPTY_DOWNSTREAM_ROUTING_POLICY)).toEqual([flash]);
  expect(await (await list()).json()).toEqual({ models: [{ name: 'models/' + flash, displayName: flash }] });
});

it('批量读取通道配置时不把路由回填的名称当作显式来源，也不提前抽取权重', async () => {
  const { db, schema } = await manualRoute('new-api', ['']);
  await db.update(schema.tokenRoutes).set({ modelPattern: 'internal', displayName: 'public' }).run();
  const account = await db.select().from(schema.accounts).get();
  const names = Array.from({ length: 32 }, (_, index) => 'family-' + index + '-model');
  const routes = names.map((_, index) => ({ id: 1000 + index, modelPattern: 'family-' + index + '-*' }));
  await db.insert(schema.tokenRoutes).values(routes).run();
  await db.insert(schema.routeChannels).values(routes.map(({ id }, index) => ({
    accountId: account.id, routeId: id, sourceModel: names[index],
  }))).run();
  const { geminiListCandidates } = await import('../surfaces/geminiModelList.js');
  const queries = vi.spyOn(Database.prototype, 'prepare');
  const random = vi.spyOn(Math, 'random');
  try {
    const candidates = await geminiListCandidates(EMPTY_DOWNSTREAM_ROUTING_POLICY);
    expect(queries.mock.calls.filter(([sql]) => /^select/i.test(sql)).length).toBeLessThanOrEqual(5);
    expect(random).not.toHaveBeenCalled();
    expect(candidates.sort()).toEqual(['public', ...names].sort());
  } finally {
    random.mockRestore();
    queries.mockRestore();
  }
});

it('首页候选为空时刷新一次并按原密钥权限重建列表', async () => {
  const { list, updateRoute } = await manualRoute('new-api', [flash, pro], ['gemini-*-pro']);
  await updateRoute({ enabled: false });
  refresh.mockImplementationOnce(() => updateRoute({ enabled: true }));
  expect(await (await list()).json()).toEqual({ models: [{ name: 'models/' + pro, displayName: pro }] });
  expect(refresh).toHaveBeenCalledTimes(1);
});

it('刷新后重新读取获授权路由的别名，不公开其上游模型名', async () => {
  const { list, updateRoute, allowRouteOnly } = await manualRoute('new-api');
  await allowRouteOnly();
  refresh.mockImplementationOnce(() => updateRoute({ displayName: 'new-alias' }));
  expect(await (await list()).json()).toEqual({ models: [{ name: 'models/new-alias', displayName: 'new-alias' }] });
  expect(refresh).toHaveBeenCalledTimes(1);
});

it('刷新后仍无候选时每个首页请求只刷新一次并返回 503', async () => {
  const { list } = await manualRoute('new-api', []);
  for (const count of [1, 2]) {
    const response = await list();
    expect(response.status).toBe(503);
    expect((await response.json()).error.message).toBe('No available channels for Gemini models');
    expect(refresh).toHaveBeenCalledTimes(count);
  }
});

it('指定通道和翻页时来源失效直接返回 503，不刷新', async () => {
  const { channelIds, list, updateRoute } = await manualRoute('new-api', [flash, pro]);
  const first = await (await list('?pageSize=1')).json();
  expect(first.nextPageToken).toEqual(expect.any(String));
  await updateRoute({ enabled: false });
  expect((await list('?pageToken=' + first.nextPageToken)).status).toBe(503);
  expect((await list('', {
    'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': String(channelIds[0]),
  })).status).toBe(503);
  expect(refresh).not.toHaveBeenCalled();
});

it('原生列表请求失败后耗尽候选时保留上游错误，不刷新', async () => {
  const { list } = await manualRoute('gemini');
  nativeList.mockReturnValue(502);
  expect((await list()).status).toBe(502);
  expect(nativeList).toHaveBeenCalledTimes(1);
  expect(refresh).not.toHaveBeenCalled();
});
