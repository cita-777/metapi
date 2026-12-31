import { useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { getRequiredRow } from '../../test-fixtures/tempDb.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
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
const nativeList = vi.fn<(query: Record<string, string>, site: string, apiKey: unknown) => {
  status?: number; body?: unknown; disconnect?: boolean;
}>();
let url: string;

beforeAll(async () => {
  upstream.get<{ Querystring: Record<string, string>; Params: { site: string } }>('/:site/v1beta/models', ({ query, params, headers }, reply) => {
    const { status = 200, body = { models: [nativeModel] }, disconnect } = nativeList(query, params.site, headers['x-goog-api-key']);
    if (disconnect) return reply.raw.destroy();
    return reply.code(status).send(body);
  });
  url = await upstream.listen({ host: '127.0.0.1', port: 0 });
});
afterAll(() => upstream.close());
beforeEach(() => {
  refresh.mockReset();
  nativeList.mockReset().mockReturnValue({});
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
    const route = await getRequiredRow(db.select().from(schema.tokenRoutes));
    await db.update(schema.downstreamApiKeys).set({ allowedRouteIds: JSON.stringify([route.id]) })
      .where(eq(schema.downstreamApiKeys.id, key.id)).run();
  };
  return { db, schema, channelIds, keyId: key.id, list, updateRoute, allowRouteOnly };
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
  const account = await getRequiredRow(db.select().from(schema.accounts));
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
  nativeList.mockReturnValue({ status: 502 });
  expect((await list()).status).toBe(502);
  expect(nativeList).toHaveBeenCalledTimes(1);
  expect(refresh).not.toHaveBeenCalled();
});

const names = ['gemini-a', 'gemini-b', 'gemini-c'];

async function pooledRoute(platform: string, routingStrategy = 'weighted') {
  const { db, schema, list } = await manualRoute(platform, [''], names);
  const { tokenRouter, invalidateTokenRouterCache } = await import('../../services/tokenRouter.js');
  const first = await getRequiredRow(db.select().from(schema.accounts));
  const provider = 'gemini-cli';
  await db.update(schema.accounts).set({ apiToken: null, oauthProvider: provider }).run();
  const second = await db.insert(schema.accounts).values({
    siteId: first.siteId, oauthProvider: provider, accessToken: crypto.randomUUID(),
  }).returning().get();
  const unit = await db.insert(schema.oauthRouteUnits).values({
    siteId: first.siteId, name: 'Gemini', provider, strategy: 'round_robin',
  }).returning().get();
  await db.insert(schema.oauthRouteUnitMembers).values([first, second].map(({ id }, sortOrder) => ({
    unitId: unit.id, accountId: id, sortOrder,
  }))).run();
  await db.update(schema.tokenRoutes).set({ routingStrategy }).run();
  await db.update(schema.routeChannels).set({ oauthRouteUnitId: unit.id }).run();
  invalidateTokenRouterCache();
  const selection = async () => ({
    channel: (await getRequiredRow(db.select().from(schema.routeChannels))).lastSelectedAt,
    members: (await db.select().from(schema.oauthRouteUnitMembers).orderBy(schema.oauthRouteUnitMembers.sortOrder).all())
      .map((member) => member.lastSelectedAt),
  });
  const nextAccount = async () => (await tokenRouter.selectChannel(names[0]))?.account.id;
  return { db, schema, list, first, second, selection, nextAccount };
}

it.each(['gemini', 'antigravity'])('%s 加权通道翻完全部页始终使用首页的 OAuth 成员，不推进轮询', async (platform) => {
  const { list, first, second, selection, nextAccount } = await pooledRoute(platform);
  nativeList.mockImplementation(({ pageToken }) => {
    const index = Number(pageToken ?? 0);
    return { body: {
      models: [{ name: 'models/' + names[index] }],
      nextPageToken: index + 1 < names.length ? String(index + 1) : undefined,
    } };
  });
  let cursor: string | undefined;
  let initial: Awaited<ReturnType<typeof selection>> | undefined;
  for (const name of names) {
    const response = await list('?pageSize=1' + (cursor ? '&pageToken=' + cursor : ''));
    expect(response.status).toBe(200);
    const page = await response.json();
    expect(page.models).toMatchObject([{ name: 'models/' + name }]);
    if (!cursor) {
      initial = await selection();
      expect(initial.members).toEqual([expect.any(String), null]);
    }
    cursor = page.nextPageToken;
    if (name !== names.at(-1)) expect(cursor).toEqual(expect.any(String));
  }
  expect(cursor).toBeUndefined();
  expect(await selection()).toEqual(initial);
  expect(await nextAccount()).toBe(second.id);
  expect(nativeList).toHaveBeenCalledTimes(platform === 'gemini' ? names.length : 0);
  for (const [query, , apiKey] of nativeList.mock.calls) {
    expect(query).not.toHaveProperty('key');
    expect(apiKey).toBe(first.accessToken);
  }
  expect(refresh).not.toHaveBeenCalled();
});

it.each([
  ['prefer', '协议降档'], ['strict', '协议降档'], ['strict', '停用'],
] as const)('%s 翻页时原成员%s，只按原成员的当前资格和协议判断', async (mode, change) => {
  withConfig({ protocolRoutingMode: mode });
  const { db, schema, list, first, second, selection, nextAccount } = await pooledRoute('gemini', 'round_robin');
  nativeList.mockReturnValueOnce({ body: { models: [], nextPageToken: 'next' } });
  const page = await (await list('?pageSize=1')).json();
  expect(page.nextPageToken).toEqual(expect.any(String));
  const initial = await selection();
  expect(initial.members).toEqual([expect.any(String), null]);
  const pricing = await import('../../services/modelPricingService.js');
  const cached = vi.spyOn(pricing, 'getCachedModelEndpointTypes').mockImplementation(({ account }) =>
    change === '协议降档' && account.id === first.id ? ['chat'] : ['gemini']);
  try {
    if (change === '停用') {
      await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, first.id)).run();
    }
    const response = await list('?pageToken=' + page.nextPageToken);
    if (mode === 'prefer') {
      expect(response.status).toBe(200);
      expect(nativeList).toHaveBeenCalledTimes(2);
      const [query, , apiKey] = nativeList.mock.calls[1];
      expect(query).toEqual({ pageToken: 'next' });
      expect(apiKey).toBe(first.accessToken);
    } else {
      expect(response.status).toBe(503);
      expect((await response.json()).error.message).toBe('Gemini model list source is unavailable. Restart pagination.');
      expect(nativeList).toHaveBeenCalledTimes(1);
    }
    expect(await selection()).toEqual(initial);
    expect(await nextAccount()).toBe(second.id);
    expect(refresh).not.toHaveBeenCalled();
  } finally { cached.mockRestore(); }
});

it.each(['停用', '冷却', '更换身份', '更换凭据'])('游标成员%s后返回 503，不占用其他成员的轮次', async (change) => {
  const { db, schema, list, first, second, selection, nextAccount } = await pooledRoute('antigravity', 'round_robin');
  const page = await (await list('?pageSize=1')).json();
  expect(page.nextPageToken).toEqual(expect.any(String));
  const initial = await selection();
  if (change === '冷却') {
    await db.update(schema.oauthRouteUnitMembers).set({ cooldownUntil: new Date(Date.now() + 60_000).toISOString() })
      .where(eq(schema.oauthRouteUnitMembers.accountId, first.id)).run();
  } else {
    const values = change === '停用' ? { status: 'disabled' }
      : change === '更换身份' ? { identityRevision: first.identityRevision + 1 } : { accessToken: crypto.randomUUID() };
    await db.update(schema.accounts).set(values).where(eq(schema.accounts.id, first.id)).run();
  }
  // 保留首页的路由缓存，凭据变化或冷却必须立即生效。
  expect((await list('?pageToken=' + page.nextPageToken)).status).toBe(503);
  expect(await selection()).toEqual(initial);
  expect(await nextAccount()).toBe(second.id);
  expect(refresh).not.toHaveBeenCalled();
});

it.each(['移除', '新增'])('本地列表前部%s名称后，原有名称不重不漏', async (change) => {
  const earlier = 'gemini-0';
  const { db, schema, list, channelIds } = await manualRoute('new-api', [names[2], names[0], names[1], earlier]);
  const { invalidateTokenRouterCache } = await import('../../services/tokenRouter.js');
  const setEnabled = async (index: number, enabled: boolean) => {
    await db.update(schema.routeChannels).set({ enabled }).where(eq(schema.routeChannels.id, channelIds[index])).run();
    invalidateTokenRouterCache();
  };
  await setEnabled(3, false);
  const first = await (await list('?pageSize=1', {
    'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': String(channelIds[0]),
  })).json();
  expect(first.models).toMatchObject([{ displayName: names[0] }]);
  if (change === '移除') await setEnabled(1, false);
  else await setEnabled(3, true);
  const second = await (await list('?pageSize=1&pageToken=' + first.nextPageToken)).json();
  expect(second.models).toMatchObject([{ displayName: names[1] }]);
  const last = await (await list('?pageSize=1&pageToken=' + second.nextPageToken)).json();
  expect(last).toEqual({ models: [{ name: 'models/' + names[2], displayName: names[2] }] });
  const restarted = await (await list('?pageSize=1')).json();
  expect(restarted.models).toMatchObject([{ displayName: change === '移除' ? names[1] : earlier }]);
  expect(refresh).not.toHaveBeenCalled();
});

it('本地列表整页权限被撤销时返回空页及后续游标，只复核当页名称', async () => {
  const { db, schema, list, keyId } = await manualRoute('new-api', names);
  const first = await (await list('?pageSize=1')).json();
  await db.update(schema.downstreamApiKeys).set({ supportedModels: JSON.stringify([names[0], names[2]]) })
    .where(eq(schema.downstreamApiKeys.id, keyId)).run();
  const { tokenRouter } = await import('../../services/tokenRouter.js');
  const candidates = vi.spyOn(tokenRouter, 'getAvailableModels');
  const explain = vi.spyOn(tokenRouter, 'explainSelection');
  try {
    const second = await (await list('?pageSize=1&pageToken=' + first.nextPageToken)).json();
    expect(second).toEqual({ models: [], nextPageToken: expect.any(String) });
    const last = await (await list('?pageSize=1&pageToken=' + second.nextPageToken)).json();
    expect(last).toEqual({ models: [{ name: 'models/' + names[2], displayName: names[2] }] });
    expect(candidates).not.toHaveBeenCalled();
    expect(explain.mock.calls.map(([name]) => name)).toEqual([names[2]]);
    expect(refresh).not.toHaveBeenCalled();
  } finally {
    candidates.mockRestore();
    explain.mockRestore();
  }
});

it('通配路由不再发现当页模型时跳过该名称，保留后续游标', async () => {
  const { db, schema, list } = await manualRoute('new-api', ['']);
  const account = await getRequiredRow(db.select().from(schema.accounts));
  await db.insert(schema.modelAvailability).values(names.map((modelName) => ({
    accountId: account.id, modelName, available: true,
  }))).run();
  const first = await (await list('?pageSize=1')).json();
  expect(first.models).toMatchObject([{ displayName: names[0] }]);
  await db.update(schema.modelAvailability).set({ available: false })
    .where(eq(schema.modelAvailability.modelName, names[1])).run();
  const second = await (await list('?pageSize=1&pageToken=' + first.nextPageToken)).json();
  expect(second).toEqual({ models: [], nextPageToken: expect.any(String) });
  const last = await (await list('?pageSize=1&pageToken=' + second.nextPageToken)).json();
  expect(last).toEqual({ models: [{ name: 'models/' + names[2], displayName: names[2] }] });
  expect(refresh).not.toHaveBeenCalled();
});

it('本地游标共享名称数组，绑定密钥和 API 版本，最多保留 1024 条且 10 分钟过期', async () => {
  const { keyId } = await manualRoute('new-api', names);
  const { createGeminiModelPages, readRouteAwareGeminiModels, selectGeminiListSource } = await import('../surfaces/geminiModelList.js');
  const source = await selectGeminiListSource(names, EMPTY_DOWNSTREAM_ROUTING_POLICY, [], null);
  const first = await readRouteAwareGeminiModels(names, EMPTY_DOWNSTREAM_ROUTING_POLICY, 1);
  expect(first.next?.names).toEqual(names);
  const second = await readRouteAwareGeminiModels([], EMPTY_DOWNSTREAM_ROUTING_POLICY, 1, first.next);
  expect(second.next?.names).toBe(first.next?.names);

  const pages = createGeminiModelPages();
  const save = () => pages.save('v1beta', keyId, source!, first.next!);
  const oldest = save();
  for (let index = 1; index < 1024; index++) save();
  expect(pages.read(oldest, 'v1beta', keyId)).toBeDefined();
  const latest = save();
  expect(pages.read(oldest, 'v1beta', keyId)).toBeUndefined();
  expect(pages.read(latest, 'v1', keyId)).toBeUndefined();
  expect(pages.read(latest, 'v1beta', keyId + 1)).toBeUndefined();
  const now = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 10 * 60_000);
  try {
    expect(pages.read(latest, 'v1beta', keyId)).toBeUndefined();
  } finally { now.mockRestore(); }
});

it('严格模式指定原生通道后，首页和后续页只在请求头使用该站点覆盖的 Key', async () => {
  withConfig({ protocolRoutingMode: 'strict' });
  const { db, schema, list, channelIds } = await manualRoute('gemini', [flash, flash]);
  await db.update(schema.sites).set({
    customHeaders: JSON.stringify({ 'X-Goog-Api-Key': 'second-site-key' }),
    customHeadersOverrideRequestHeaders: true,
  }).where(eq(schema.sites.url, url + '/1')).run();
  nativeList.mockReturnValueOnce({ body: { models: [nativeModel], nextPageToken: 'next' } });
  const first = await (await list('', {
    'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': String(channelIds[1]),
  })).json();
  expect(first.nextPageToken).toEqual(expect.any(String));
  expect((await list('?pageToken=' + first.nextPageToken)).status).toBe(200);
  expect(nativeList.mock.calls).toEqual([
    [{}, '1', 'second-site-key'],
    [{ pageToken: 'next' }, '1', 'second-site-key'],
  ]);
});

it.each([
  { override: true, nextKey: 'changed-secret', restart: true },
  { override: false, nextKey: 'first-secret', restart: true },
  { override: true, nextKey: 'first-secret', restart: false },
])('原生列表按实际发出的 Key 复核游标，覆盖 $override，重新分页 $restart', async ({ override, nextKey, restart }) => {
  const { db, schema, list } = await manualRoute('gemini');
  const configure = async (key: string, enabled: boolean, trace: string) => {
    await db.update(schema.sites).set({
      customHeaders: JSON.stringify({ 'X-Goog-Api-Key': key, 'X-Trace': trace }),
      customHeadersOverrideRequestHeaders: enabled,
    }).run();
  };
  await configure('first-secret', true, 'first');
  nativeList.mockReturnValueOnce({ body: { models: [nativeModel], nextPageToken: 'upstream-page' } });
  const first = await (await list()).json();
  expect(first.nextPageToken).toEqual(expect.any(String));
  expect(JSON.stringify(first)).not.toMatch(/first-secret|upstream-page/);
  expect(nativeList.mock.calls[0][2]).toBe('first-secret');

  await configure(nextKey, override, 'second');
  const response = await list('?pageToken=' + first.nextPageToken);
  expect(response.status).toBe(restart ? 503 : 200);
  const body = await response.text();
  expect(body).not.toMatch(/first-secret|changed-secret|upstream-page/);
  if (restart) {
    expect(body).toContain('Restart pagination');
    expect(nativeList).toHaveBeenCalledTimes(1);
  } else {
    expect(nativeList.mock.calls[1]).toEqual([{ pageToken: 'upstream-page' }, '0', 'first-secret']);
  }
  expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ failCount: 0, lastFailAt: null, cooldownUntil: null });
  expect(refresh).not.toHaveBeenCalled();
});

it.each([400, 422])('原生列表拒绝 pageSize 时透传 %i，不重试也不冷却通道', async (status) => {
  const { db, schema, list } = await manualRoute('gemini', [flash, flash]);
  const body = { error: { code: status, status: 'INVALID_ARGUMENT', message: 'pageSize is too large' } };
  nativeList.mockReturnValueOnce({ status, body });
  const response = await list('?pageSize=9999');
  expect(response.status).toBe(status);
  expect(await response.text()).toBe(JSON.stringify(body));
  expect(nativeList).toHaveBeenCalledTimes(1);
  for (const channel of await db.select().from(schema.routeChannels).all()) {
    expect(channel).toMatchObject({ failCount: 0, lastFailAt: null, cooldownUntil: null });
  }
  expect((await list('?pageSize=1')).status).toBe(200);
  expect(nativeList.mock.calls.map(([, site]) => site)).toEqual(['0', '0']);
  expect(refresh).not.toHaveBeenCalled();
});

const billingError = { code: 400, status: 'FAILED_PRECONDITION', message: '当前地区需要为项目开通计费' };

it.each([
  [{ message: 'Invalid page token' }, false],
  [{ code: 400, status: 'INVALID_ARGUMENT', message: 'Invalid page token' }, false],
  [billingError, true],
] as const)('原生列表后续页透传 400 %j，固定来源并按错误类型记失败', async (error, recordFailure) => {
  const { db, schema, list } = await manualRoute('gemini', [flash, flash]);
  nativeList.mockReturnValueOnce({ body: { models: [nativeModel], nextPageToken: 'next' } });
  const first = await (await list()).json();
  const body = { error };
  nativeList.mockReturnValueOnce({ status: 400, body });
  const response = await list('?pageToken=' + first.nextPageToken);
  expect(response.status).toBe(400);
  expect(await response.text()).toBe(JSON.stringify(body));
  expect(nativeList.mock.calls.map(([, site]) => site)).toEqual(['0', '0']);
  expect(nativeList.mock.calls[1][0].pageToken).toBe('next');
  const channels = await db.select().from(schema.routeChannels).orderBy(schema.routeChannels.priority).all();
  expect(channels[0]).toMatchObject(recordFailure
    ? { failCount: 1, lastFailAt: expect.any(String), cooldownUntil: expect.any(String) }
    : { failCount: 0, lastFailAt: null, cooldownUntil: null });
  expect(channels[1]).toMatchObject({ failCount: 0, lastFailAt: null, cooldownUntil: null });
  if (!recordFailure) {
    expect((await list()).status).toBe(200);
    expect(nativeList.mock.calls[2][1]).toBe('0');
  }
  expect(refresh).not.toHaveBeenCalled();
});

it.each([
  [401, 'unauthorized'], [403, 'forbidden'], [429, 'rate limit'], [503, 'unavailable'],
  [400, 'invalid API key'], [400, 'API_KEY_INVALID'], [400, 'unsupported endpoint'], [404, 'not found'],
  [400, { code: 400, status: 'INVALID_ARGUMENT', details: [{ reason: 'API_KEY_INVALID' }] }],
  [400, { code: 400, status: 'FAILED_PRECONDITION', message: 'User location is not supported for the API use.' }],
  [400, billingError],
  [400, 'invalid request body', ''], [0, '网络断开'],
] as const)('原生列表上游故障 %i %j 仍记失败并换通道', async (status, error, query: string = '?pageSize=1') => {
  const { db, schema, channelIds, list } = await manualRoute('gemini', [flash, flash]);
  const body = { error: typeof error === 'string' ? { message: error } : error };
  nativeList.mockReturnValueOnce(status === 0 ? { disconnect: true } : { status, body });
  expect((await list(query)).status).toBe(200);
  expect(nativeList.mock.calls.map(([, site]) => site)).toEqual(['0', '1']);
  const first = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channelIds[0])).get();
  expect(first).toMatchObject({ lastFailAt: expect.any(String), cooldownUntil: expect.any(String) });
  expect(refresh).not.toHaveBeenCalled();
});
