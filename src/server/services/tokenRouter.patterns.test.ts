import { getRequiredRow, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { EMPTY_DOWNSTREAM_ROUTING_POLICY } from './downstreamPolicyTypes.js';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

type DbModule = typeof import('../db/index.js');
type TokenRouterModule = typeof import('./tokenRouter.js');

describe('TokenRouter patterns and model mapping', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let TokenRouter: TokenRouterModule['TokenRouter'];
  let invalidateTokenRouterCache: TokenRouterModule['invalidateTokenRouterCache'];
  let tokenRouterTestUtils: TokenRouterModule['__tokenRouterTestUtils'];
  let idSeed = 0;

  const nextId = () => {
    idSeed += 1;
    return idSeed;
  };

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const tokenRouterModule = await import('./tokenRouter.js');
    TokenRouter = tokenRouterModule.TokenRouter;
    invalidateTokenRouterCache = tokenRouterModule.invalidateTokenRouterCache;
    tokenRouterTestUtils = tokenRouterModule.__tokenRouterTestUtils;
  });

  beforeEach(async () => {
    idSeed = 0;
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    invalidateTokenRouterCache();
  });

  afterAll(() => {
    invalidateTokenRouterCache();
  });

  async function createSite(namePrefix: string) {
    const id = nextId();
    return await db.insert(schema.sites).values({
      name: `${namePrefix}-${id}`,
      url: `https://${namePrefix}-${id}.example.com`,
      platform: 'new-api',
      status: 'active',
    }).returning().get();
  }

  async function createAccount(siteId: number, usernamePrefix: string) {
    const id = nextId();
    return await db.insert(schema.accounts).values({
      siteId,
      username: `${usernamePrefix}-${id}`,
      accessToken: `access-${id}`,
      apiToken: `sk-${id}`,
      status: 'active',
    }).returning().get();
  }

  async function createRouteWithSingleChannel(
    modelPattern: string,
    modelMapping?: string,
    options?: { displayName?: string; sourceModel?: string | null },
  ) {
    const site = await createSite('pattern-site');
    const account = await createAccount(site.id, 'pattern-user');
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern,
      displayName: options?.displayName,
      modelMapping,
      enabled: true,
    }).returning().get();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: null,
      sourceModel: options?.sourceModel ?? null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();
    return { route, channel };
  }

  async function createExplicitGroupRoute(
    displayName: string,
    sourceRouteIds: number[],
  ) {
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: displayName,
      displayName,
      routeMode: 'explicit_group',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeGroupSources).values(
      sourceRouteIds.map((sourceRouteId) => ({
        groupRouteId: route.id,
        sourceRouteId,
      })),
    ).run();

    return route;
  }

  it('预览既有成本路由时使用保存的权重，切换预设才改用全局权重', async () => {
    const weights = { baseWeightFactor: 0.125, valueScoreFactor: 0.875, costWeight: 1, balanceWeight: 0, usageWeight: 0 };
    const saved = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'cost-model', routingStrategy: 'weighted',
      routingConfig: JSON.stringify({ version: 1, preset: 'cost', weights }),
    }).returning().get();
    const router = new TokenRouter();
    const draft = {
      id: saved.id, modelPattern: saved.modelPattern, displayName: 'Renamed', enabled: true,
      routeMode: 'pattern' as const, routingStrategy: 'weighted' as const, sourceRouteIds: [], channels: [],
    };
    const preview = (routingPreset: 'cost' | 'balanced') => router.previewRouteDraft({
      route: { ...draft, routingPreset }, model: saved.modelPattern, iterations: 1,
    });
    const liveDecision = await router.explainSelectionForRoute(saved.id, saved.modelPattern);
    expect(liveDecision.effectiveWeights).toEqual(weights);
    expect((await preview('cost')).decision.effectiveWeights).toEqual(weights);
    expect((await preview('balanced')).decision.effectiveWeights).toEqual((await import('../config.js')).config.routingWeights);
  });

  it('matches routes with re: regex patterns', async () => {
    await createRouteWithSingleChannel('re:^claude-(opus|sonnet)-4-6$');
    const router = new TokenRouter();

    const matched = await router.selectChannel('claude-opus-4-6');
    const unmatched = await router.selectChannel('claude-haiku-4-6');

    expect(matched).toBeTruthy();
    expect(matched?.actualModel).toBe('claude-opus-4-6');
    expect(unmatched).toBeNull();
  });

  it('ignores invalid re: patterns and falls back to next matched route', async () => {
    const invalid = await createRouteWithSingleChannel('re:([a-z');
    const glob = await createRouteWithSingleChannel('claude-*');
    const router = new TokenRouter();

    const selected = await router.selectChannel('claude-opus-4-6');
    expect(selected).toBeTruthy();
    expect(selected?.channel.id).toBe(glob.channel.id);
    expect(selected?.channel.id).not.toBe(invalid.channel.id);
  });

  it('supports exact, glob and re: keys in modelMapping with exact taking precedence', async () => {
    const mapping = JSON.stringify({
      'claude-sonnet-4-6': 'target-exact',
      'claude-sonnet-*': 'target-glob',
      're:^gpt-4o-mini-\\d+$': 'target-regex',
    });
    await createRouteWithSingleChannel('*', mapping);
    const router = new TokenRouter();

    const exact = await router.selectChannel('claude-sonnet-4-6');
    const glob = await router.selectChannel('claude-sonnet-4-7');
    const regex = await router.selectChannel('gpt-4o-mini-20250101');

    expect(exact?.actualModel).toBe('target-exact');
    expect(glob?.actualModel).toBe('target-glob');
    expect(regex?.actualModel).toBe('target-regex');
  });

  it('resolves mapped models from parsed object input for helper-level callers', () => {
    expect(tokenRouterTestUtils.resolveMappedModel('claude-sonnet-4-6', {
      'claude-sonnet-4-6': 'target-exact',
      'claude-sonnet-*': 'target-glob',
    })).toBe('target-exact');
    expect(tokenRouterTestUtils.resolveMappedModel('claude-sonnet-4-7', {
      'claude-sonnet-4-6': 'target-exact',
      'claude-sonnet-*': 'target-glob',
    })).toBe('target-glob');
  });

  it('matches a route by display name alias as an exposed model', async () => {
    await createRouteWithSingleChannel(
      're:^claude-(opus|sonnet)-4-5$',
      undefined,
      {
        displayName: 'claude-opus-4-6',
        sourceModel: 'claude-opus-4-5',
      },
    );
    const router = new TokenRouter();

    const selected = await router.selectChannel('claude-opus-4-6');
    const decision = await router.explainSelection('claude-opus-4-6');
    const exposedModels = await router.getAvailableModels();

    expect(selected).toBeTruthy();
    expect(selected?.actualModel).toBe('claude-opus-4-5');
    expect(decision.actualModel).toBe('claude-opus-4-5');
    expect(exposedModels).toContain('claude-opus-4-6');
  });

  it('prefers a group display-name alias over a colliding exact route', async () => {
    const source = await createRouteWithSingleChannel(
      'claude-opus-4-5',
      undefined,
      {
        sourceModel: 'claude-opus-4-5',
      },
    );
    const exact = await createRouteWithSingleChannel(
      'claude-opus-4-6',
      undefined,
      {
        sourceModel: 'claude-opus-4-6',
      },
    );
    const grouped = await createExplicitGroupRoute('claude-opus-4-6', [source.route.id]);
    const router = new TokenRouter();

    const selected = await router.selectChannel('claude-opus-4-6');
    const decision = await router.explainSelection('claude-opus-4-6');

    expect(selected).toBeTruthy();
    expect(selected?.channel.routeId).toBe(source.route.id);
    expect(selected?.channel.id).not.toBe(exact.channel.id);
    expect(selected?.actualModel).toBe('claude-opus-4-5');
    expect(decision.routeId).toBe(grouped.id);
    expect(decision.actualModel).toBe('claude-opus-4-5');
  });

  it('updates both cached views of a shared channel after recording a failure', async () => {
    const source = await createRouteWithSingleChannel('pooled-model');
    const group = await createExplicitGroupRoute('pooled-alias', [source.route.id]);
    const router = new TokenRouter();
    const ids = [source.route.id, group.id];
    const before = await router.explainSelectionRouteWideBatch(ids);
    for (const id of ids) expect(before[id].selectedChannelId).toBe(source.channel.id);

    await router.recordFailure(source.channel.id, { status: 502, modelName: 'pooled-model' });
    const after = await router.explainSelectionRouteWideBatch(ids);
    for (const id of ids) {
      expect(after[id].candidates).toContainEqual(expect.objectContaining({ channelId: source.channel.id, eligible: false }));
    }
  });

  it('群组只派发给可用来源，账号恢复后能再次选中原来源', async () => {
    const { rebuildTokenRoutesFromAvailability: rebuild } = await import('./modelService.js');
    const first = await createRouteWithSingleChannel('mimo-v2-omni', undefined, { displayName: 'omni' });
    const other = await createRouteWithSingleChannel('mimo-v2-flash');
    for (const { route, channel } of [first, other]) {
      await db.insert(schema.modelAvailability).values({
        accountId: channel.accountId, modelName: route.modelPattern, available: true,
      }).run();
    }
    await db.update(schema.accounts).set({ accessToken: '', extraConfig: '{"credentialMode":"apikey"}' }).run();
    const group = await createExplicitGroupRoute('mimo', [first.route.id, other.route.id]);
    const router = new TokenRouter();
    expect((await router.explainSelection('mimo')).candidates).toHaveLength(2);

    await db.update(schema.accounts).set({ status: 'expired' }).where(eq(schema.accounts.id, first.channel.accountId)).run();
    await rebuild();
    expect(await router.getAvailableModels()).toEqual(['mimo']);
    expect(await router.selectChannel('omni')).toBeNull();
    expect((await router.selectChannel('mimo'))?.channel.id).toBe(other.channel.id);
    await db.update(schema.accounts).set({ status: 'active' }).run();
    await rebuild();
    expect(await router.selectNextChannel('mimo', [other.channel.id])).toMatchObject({
      channel: { routeId: first.route.id }, actualModel: first.route.modelPattern,
    });
    expect((await router.explainSelection('mimo')).routeId).toBe(group.id);
  });

  it.each(['通配', '显示名'])('精确路由清空时由%s路由接手，来源恢复后精确路由重新优先', async (kind) => {
    const { rebuildTokenRoutesFromAvailability: rebuild } = await import('./modelService.js');
    const model = 'gpt-4o-mini';
    const exact = await createRouteWithSingleChannel(model);
    const fallback = await createRouteWithSingleChannel(kind === '通配' ? 'gpt-*' : 'other-*', undefined, {
      displayName: kind === '显示名' ? model : undefined, sourceModel: model,
    });
    await db.update(schema.routeChannels).set({ manualOverride: true }).where(eq(schema.routeChannels.id, fallback.channel.id)).run();
    await createExplicitGroupRoute('public', [exact.route.id]);
    const accountId = exact.channel.accountId;
    await db.insert(schema.modelAvailability).values({ accountId, modelName: model, available: true }).run();
    const router = new TokenRouter();
    expect((await router.selectChannel(model))?.channel.id).toBe(exact.channel.id);

    await db.update(schema.accounts).set({ status: 'expired', accessToken: '' }).where(eq(schema.accounts.id, accountId)).run();
    await rebuild();
    expect(await router.selectChannel('public')).toBeNull();
    expect((await router.selectChannel(model))?.channel.id).toBe(fallback.channel.id);
    expect((await router.previewSelectedChannel(model))?.channel.id).toBe(fallback.channel.id);
    expect((await router.selectNextChannel(model, [exact.channel.id]))?.channel.id).toBe(fallback.channel.id);
    expect((await router.explainSelection(model)).routeId).toBe(fallback.route.id);
    expect(await router.getAvailableModels(undefined, { includeChannelSourceModels: true })).toContain(model);
    const source = await router.selectModelListSource([model], EMPTY_DOWNSTREAM_ROUTING_POLICY, [], () => true);
    expect(source?.selected.channel.id).toBe(fallback.channel.id);

    await db.update(schema.accounts).set({ status: 'active' }).where(eq(schema.accounts.id, accountId)).run();
    await rebuild();
    expect((await router.selectChannel(model))?.channel.routeId).toBe(exact.route.id);
    expect((await router.selectChannel('public'))?.channel.routeId).toBe(exact.route.id);
  });

  it.each([{ cooldownUntil: '2099-01-01T00:00:00.000Z' }, { enabled: false }])('精确路由通道暂不可用时仍优先匹配 %j', async (state) => {
    const model = 'gpt-4o-mini';
    const exact = await createRouteWithSingleChannel(model);
    const fallback = await createRouteWithSingleChannel('gpt-*');
    await db.update(schema.routeChannels).set(state).where(eq(schema.routeChannels.id, exact.channel.id)).run();
    const router = new TokenRouter();
    const onlyWildcard = { ...EMPTY_DOWNSTREAM_ROUTING_POLICY, allowedRouteIds: [fallback.route.id] };
    expect((await router.selectChannel(model, onlyWildcard))?.channel.id).toBe(fallback.channel.id);
    expect(await router.selectChannel(model)).toBeNull();
    expect((await router.explainSelection(model)).routeId).toBe(exact.route.id);
  });

  it('空精确路由不能让未授权的通配路由接手', async () => {
    const model = 'gpt-4o-mini';
    const exact = await db.insert(schema.tokenRoutes).values({ modelPattern: model }).returning().get();
    await createRouteWithSingleChannel('gpt-*', undefined, { sourceModel: model });
    const router = new TokenRouter();
    for (const policy of [
      { ...EMPTY_DOWNSTREAM_ROUTING_POLICY, allowedRouteIds: [exact.id] },
      { ...EMPTY_DOWNSTREAM_ROUTING_POLICY, supportedModels: ['other-*'] },
    ]) {
      expect(await router.selectChannel(model, policy)).toBeNull();
      expect(await router.previewSelectedChannel(model, policy)).toBeNull();
      expect(await router.selectModelListSource([model], policy, [], () => true)).toBeNull();
      expect(await router.getAvailableModels(policy, { includeChannelSourceModels: true })).not.toContain(model);
    }
  });

  it.each(['站点停用模型', '全局白名单', '品牌屏蔽'])('%s 只移除自动通道，手调通道仍可用，解除后自动通道恢复', async (rule) => {
    const { rebuildTokenRoutesFromAvailability: rebuild } = await import('./modelService.js');
    const model = 'gpt-4o';
    const { route, channel } = await createRouteWithSingleChannel(model, undefined, { sourceModel: model });
    const account = await getRequiredRow(db.select().from(schema.accounts));
    const automaticAccount = await createAccount(account.siteId, 'auto');
    await db.update(schema.accounts).set({ accessToken: '' }).run();
    await db.insert(schema.modelAvailability).values([account, automaticAccount].map(({ id }) => ({
      accountId: id, modelName: model, available: true,
    }))).run();
    const group = await createExplicitGroupRoute('public', [route.id]);
    const settings = { manualOverride: true, weight: 23, priority: 2, enabled: true };
    await db.update(schema.routeChannels).set(settings).run();
    const router = new TokenRouter();
    const selectAutomatic = () => router.selectNextChannel('public', [channel.id]);
    const automatic = { routeId: route.id, accountId: automaticAccount.id, manualOverride: false };
    expect(await rebuild()).toMatchObject({ createdChannels: 1 });
    expect((await selectAutomatic())?.channel).toMatchObject(automatic);

    if (rule === '站点停用模型') {
      await db.insert(schema.siteDisabledModels).values({ siteId: account.siteId, modelName: model }).run();
    } else {
      withConfig(rule === '全局白名单' ? { globalAllowedModels: ['other'] } : { globalBlockedBrands: ['OpenAI'] });
    }
    expect(await rebuild()).toMatchObject({ models: 0, removedChannels: 1, removedRoutes: 0 });
    expect(await selectAutomatic()).toBeNull();
    expect((await router.selectChannel('public'))?.channel).toMatchObject({ ...settings, id: channel.id });
    expect((await router.selectChannel(model))?.channel.id).toBe(channel.id);
    const preview = await router.previewRouteDraft({
      route: {
        id: group.id, modelPattern: 'public', displayName: 'public', enabled: true, routeMode: 'explicit_group',
        routingStrategy: 'weighted', sourceRouteIds: [route.id], channels: [],
      },
      model: 'public', iterations: 1,
    });
    expect(preview.decision.candidates).toMatchObject([{ channelId: channel.id, eligible: true }]);

    await db.delete(schema.siteDisabledModels).run();
    withConfig({ globalAllowedModels: [], globalBlockedBrands: [] });
    expect(await rebuild()).toMatchObject({ createdRoutes: 0, createdChannels: 1 });
    expect((await selectAutomatic())?.channel).toMatchObject(automatic);
    expect((await router.selectPreferredChannel('public', channel.id))?.channel).toMatchObject({ ...settings, id: channel.id });
  });

  it('keeps exact routes out of exposed models when covered by an explicit group', async () => {
    const source = await createRouteWithSingleChannel('gpt-5.5-openai-compact');
    const high = await createRouteWithSingleChannel('gpt-5.5-openai-compact-high');
    const exact = await createRouteWithSingleChannel('gpt-5.5-openai-compact-xhigh');
    const group = await createExplicitGroupRoute('gpt-5.5-openai-compact', [
      source.route.id,
      high.route.id,
      exact.route.id,
    ]);
    const router = new TokenRouter();

    const exposedModels = await router.getAvailableModels();
    const selected = await router.selectChannel('gpt-5.5-openai-compact-xhigh');
    const decision = await router.explainSelection('gpt-5.5-openai-compact-xhigh');

    expect(group.routeMode).toBe('explicit_group');
    expect(exposedModels).toEqual(['gpt-5.5-openai-compact']);
    expect(selected).toBeTruthy();
    expect(selected?.channel.routeId).toBe(exact.route.id);
    expect(decision.routeId).toBe(exact.route.id);
    expect(decision.actualModel).toBe('gpt-5.5-openai-compact-xhigh');
  });

  it('falls back to the source exact-route model when explicit-group channels omit sourceModel', async () => {
    const source = await createRouteWithSingleChannel('claude-opus-4-5');
    await createExplicitGroupRoute('claude-test-4.6-sonnet', [source.route.id]);
    const router = new TokenRouter();

    const selected = await router.selectChannel('claude-test-4.6-sonnet');
    const decision = await router.explainSelection('claude-test-4.6-sonnet');

    expect(selected).toBeTruthy();
    expect(selected?.actualModel).toBe('claude-opus-4-5');
    expect(decision.actualModel).toBe('claude-opus-4-5');
    expect(decision.summary).toContain('按显示名命中：claude-test-4.6-sonnet');
    expect(decision.summary).toContain('实际转发模型：claude-opus-4-5');
  });
});
