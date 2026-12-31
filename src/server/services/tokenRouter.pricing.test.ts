import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { beforeAll, beforeEach, expect, it, vi } from 'vitest';

const fetchMock = vi.hoisted(() => vi.fn());
vi.mock('undici', async (original) => ({
  ...await original<typeof import('undici')>(),
  fetch: fetchMock,
  ProxyAgent: class { constructor(readonly url: string) {} },
}));

const modelName = 'vendor/text';
const accountProxy = 'http://127.0.0.1:17991';
const siteProxy = 'http://127.0.0.1:17992';
const keys = { session: 'example-management', default: 'example-default', first: 'example-first', second: 'example-second' };
type Key = keyof typeof keys;
let database: Awaited<ReturnType<typeof migrateTestDb>>;
let pricing: typeof import('./modelPricingService.js');
let router: typeof import('./tokenRouter.js');
const reads: string[] = [];
let allowed: Key[];
let requireProxy: boolean;

beforeAll(async () => {
  database = await migrateTestDb();
  pricing = await import('./modelPricingService.js');
  router = await import('./tokenRouter.js');
});

beforeEach(() => {
  router.invalidateTokenRouterCache();
  reads.length = 0;
  allowed = ['second'];
  requireProxy = false;
  fetchMock.mockImplementation(async (url: string, init) => {
    const header = new Headers(init.headers).get('authorization');
    const role = (Object.keys(keys) as Key[]).find((name) => header === 'Bearer ' + keys[name]);
    const via = init.dispatcher?.url === accountProxy ? 'account' : init.dispatcher?.url === siteProxy ? 'site' : 'direct';
    reads.push([role ?? 'public', via].join('/'));
    if (!role || !allowed.includes(role) || (requireProxy && via !== 'account')) return Response.json({}, { status: 403 });
    const data = url.endsWith('/models/user')
      ? { id: modelName, architecture: { modality: 'text->text' }, pricing: { prompt: '0.000002', completion: '0.000006' } }
      : { model_name: modelName, model_ratio: role === 'first' ? 2 : 1, completion_ratio: 3 };
    return Response.json({ data: [data] });
  });
});

async function fixture(bindings: Key[], options: { platform?: string; proxy?: boolean; siteProxy?: boolean; accessToken?: string } = {}) {
  const { db, schema: s } = database;
  const site = await db.insert(s.sites).values({
    name: 'example', platform: options.platform ?? 'openrouter', url: 'https://example.org/' + randomUUID(),
    proxyUrl: options.siteProxy ? siteProxy : null,
  }).returning().get();
  (await import('./siteProxy.js')).invalidateSiteProxyCache();
  const account = await db.insert(s.accounts).values({
    siteId: site.id, accessToken: options.accessToken ?? keys.session, apiToken: keys.default,
    extraConfig: options.proxy ? JSON.stringify({ proxyUrl: accountProxy }) : null,
  }).returning().get();
  const route = await db.insert(s.tokenRoutes).values({ modelPattern: modelName }).returning().get();
  for (const key of bindings) {
    const token = await db.insert(s.accountTokens).values({ accountId: account.id, name: key, token: keys[key] }).returning().get();
    await db.insert(s.routeChannels).values({ routeId: route.id, accountId: account.id, tokenId: token.id }).run();
  }
  const refreshedKeys = new Set<string>();
  const refresh = () => router.tokenRouter.refreshPricingReferenceCostsForRoute(route.id, modelName, { refreshedKeys });
  const cost = () => pricing.getCachedModelRoutingReferenceCost({ site, account, modelName });
  return { refresh, cost, refreshedKeys, routeId: route.id, input: { site, account, modelName } };
}

it('参考价使用通道绑定的 Key 和连接代理，不使用失效的默认 Key', async () => {
  const { refresh, cost, input, refreshedKeys } = await fixture(['second'], { proxy: true, siteProxy: true });
  requireProxy = true;
  await refresh();
  expect(reads).toEqual(['second/account']);
  expect(cost()).toBe(4);
  expect(refreshedKeys.size).toBe(1);
  expect(refreshedKeys.has(pricing.getModelPricingCacheKey(input))).toBe(true);
});

it('通道绑定的凭据不能转发时不回退到默认 Key 取价', async () => {
  const { refresh } = await fixture(['session']);
  await refresh();
  expect(reads).toEqual([]);
});

it('支持按 Key 取价的路由单元使用实际选中成员的账号、凭据和代理', async () => {
  const { db, schema: s } = database;
  const { refresh, input, routeId, refreshedKeys } = await fixture([], { platform: 'codex' });
  const member = await db.insert(s.accounts).values({
    siteId: input.site.id, accessToken: keys.second, oauthProvider: 'codex', oauthAccountKey: 'example-member',
    extraConfig: JSON.stringify({ proxyUrl: accountProxy }),
  }).returning().get();
  const unit = await db.insert(s.oauthRouteUnits).values({
    siteId: input.site.id, provider: 'codex', name: 'example', strategy: 'round_robin', enabled: true,
  }).returning().get();
  await db.insert(s.oauthRouteUnitMembers).values({ unitId: unit.id, accountId: member.id, sortOrder: 0 }).run();
  await db.insert(s.routeChannels).values({ routeId, accountId: input.account.id, oauthRouteUnitId: unit.id }).run();
  // 仅为本用例提供按 Key 取价能力，普通 OAuth 平台仍走账户目录。
  const platforms = await import('./platforms/index.js');
  const priced = platforms.getAdapter('openrouter');
  const lookup = vi.spyOn(platforms, 'getAdapter').mockReturnValue(priced);
  try {
    await refresh();
    expect(reads).toEqual(['second/account']);
    expect(refreshedKeys.size).toBe(1);
    expect(refreshedKeys.has(pricing.getModelPricingCacheKey({ site: input.site, account: member }))).toBe(true);
  } finally {
    lookup.mockRestore();
  }
});

it('同一账号的首个通道取价失败，其他通道仍能合并补查，成功后整批去重', async () => {
  const { refresh, cost } = await fixture(['first', 'first', 'second', 'second']);
  await refresh();
  await refresh();
  expect(reads).toEqual(['first/direct', 'second/direct']);
  expect(cost()).toBe(4);
});

it('同一批次内更换访问令牌后，按新凭据取价一次并使用新参考价', async () => {
  const { db, schema: { accounts } } = database;
  const { refresh, cost, input } = await fixture(['first', 'second'], { platform: 'openai', accessToken: keys.first });
  allowed = ['first', 'second'];
  await refresh();
  expect(cost()).toBe(8);

  // 模拟自动重登后读到新行，账号代次和本批次的完成记录保持不变。
  const account = await db.update(accounts).set({ accessToken: keys.second })
    .where(eq(accounts.id, input.account.id)).returning().get();
  router.invalidateTokenRouterCache();
  await refresh();
  await refresh();
  expect(pricing.getCachedModelRoutingReferenceCost({ ...input, account })).toBe(4);
  expect(reads).toEqual(['first/direct', 'second/direct']);
});

it('已有有效目录时仍允许另一个通道补查，等待后继续使用连接代理', async () => {
  const { refresh, input, cost } = await fixture(['first', 'second'], { proxy: true });
  await pricing.fetchModelPricingCatalog({ ...input, tokenValue: keys.second });
  requireProxy = true;
  await refresh();
  expect(reads).toEqual(['second/account', 'first/account', 'second/account']);
  expect(cost()).toBe(4);
});

it('刷新失败保持未过期的目录和参考价，冷却到期不删除原有价格', async () => {
  const { refresh, input, cost } = await fixture(['first']);
  vi.useFakeTimers();
  try {
    await pricing.fetchModelPricingCatalog({ ...input, tokenValue: keys.second });
    expect(cost()).toBe(4);
    await refresh();
    await refresh();
    expect(cost()).toBe(4);
    expect(reads).toEqual(['second/direct', 'first/direct']);
    vi.advanceTimersByTime(60_000);
    expect(pricing.getCachedModelPricingCatalog(input)?.models).toHaveLength(1);
    expect(cost()).toBe(4);
    vi.advanceTimersByTime(540_000);
    expect(cost()).toBeNull();
  } finally {
    vi.useRealTimers();
  }
});

it('只有连接代理可达时按通道目录计费，计费明细不含代理或凭据', async () => {
  const { resolveAttemptBilling } = await import('../proxy-core/proxyAccounting.js');
  const { input } = await fixture([], { proxy: true });
  requireProxy = true;
  const billed = await resolveAttemptBilling({
    surface: 'embeddings', selected: { ...input, tokenValue: keys.second }, modelName,
    upstreamUsagePresent: true, upstreamHeaders: null,
    requestStartedAtMs: Date.now(), latencyMs: 1, parsedUsage: {
      promptTokens: 1_000_000, completionTokens: 1_000_000, totalTokens: 2_000_000,
      cacheReadTokens: 0, cacheCreationTokens: 0, promptTokensIncludeCache: false,
    },
  });
  expect(billed.estimatedCost).toBe(8);
  expect(reads).toEqual(['second/account']);
  expect([accountProxy, ...Object.values(keys)].some((value) => JSON.stringify(billed).includes(value))).toBe(false);
});

it.each([false, true])('普通平台仍按原有顺序只刷新一次，连接代理=%s', async (proxy) => {
  const { refresh, cost } = await fixture(['first', 'second'], { platform: 'openai', proxy, siteProxy: true });
  allowed = ['default'];
  const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
  try {
    await refresh();
    await refresh();
    const via = proxy ? 'account' : 'site';
    expect(reads).toEqual(['session/' + via, 'default/' + via]);
    expect(cost()).toBe(4);
  } finally {
    warning.mockRestore();
  }
});

it.each([
  ['new-api', true], ['new-api', false], ['anyrouter', true], ['anyrouter', false],
] as const)('%s 多通道按连接刷新，取价全程使用连接代理，使用会话=%s', async (platform, session) => {
  const accessToken = session ? 's'.repeat(80) : 'nap_' + 'A'.repeat(43);
  const { refresh, cost } = await fixture(['first', 'second'], { platform, accessToken, proxy: true, siteProxy: true });
  fetchMock.mockImplementation(async (url: string, init) => {
    const headers = new Headers(init.headers);
    const cookie = headers.get('cookie') === 'session=' + accessToken && !headers.has('authorization');
    const bearer = headers.get('authorization') === 'Bearer ' + accessToken && !headers.has('cookie');
    const via = init.dispatcher?.url === accountProxy && url.endsWith('/api/pricing');
    reads.push(via && cookie ? 'cookie' : via && bearer ? 'bearer' : 'unexpected');
    // Cookie 返回空目录时，使用同一凭据补查一次。站点访问令牌直接用 Bearer。
    return Response.json({ data: bearer ? [{ model_name: modelName, model_ratio: 1, completion_ratio: 3 }] : [] });
  });
  await refresh();
  await refresh();
  expect(reads).toEqual(session ? ['cookie', 'bearer'] : ['bearer']);
  expect(cost()).toBe(4);
});

it('代理错误不把地址或凭据写入取价日志', async () => {
  const { input } = await fixture([], { platform: 'openai', proxy: true });
  const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
  fetchMock.mockRejectedValue(new Error(accountProxy + ' ' + keys.session));
  try {
    expect(await pricing.fetchModelPricingCatalog(input)).toBeNull();
    const logged = warning.mock.calls.flat().map(String).join(' ');
    expect([accountProxy, keys.session].some((value) => logged.includes(value))).toBe(false);
  } finally {
    warning.mockRestore();
  }
});
