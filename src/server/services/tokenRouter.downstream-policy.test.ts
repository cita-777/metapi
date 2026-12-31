import { type DownstreamRoutingPolicy, EMPTY_DOWNSTREAM_ROUTING_POLICY } from './downstreamPolicyTypes.js';
import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

type DbModule = typeof import('../db/index.js');
type TokenRouterModule = typeof import('./tokenRouter.js');

describe('TokenRouter downstream policy', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let TokenRouter: TokenRouterModule['TokenRouter'];
  let invalidateTokenRouterCache: TokenRouterModule['invalidateTokenRouterCache'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const tokenRouterModule = await import('./tokenRouter.js');
    TokenRouter = tokenRouterModule.TokenRouter;
    invalidateTokenRouterCache = tokenRouterModule.invalidateTokenRouterCache;
  });

  beforeEach(async () => {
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

  it.each(['weighted', 'stable_first', 'round_robin'])('%s 将同协议档用于预览、指定、换通道和全部解释入口', async (routingStrategy) => {
    const model = 'routing-test';
    const router = new TokenRouter();
    const routeId = 71;
    await db.insert(schema.tokenRoutes).values({ id: routeId, modelPattern: model, routingStrategy }).run();
    for (const [index, platform] of ['claude', 'new-api', 'codex', 'codex'].entries()) {
      const id = 101 + index;
      await db.insert(schema.sites).values({ id, name: platform, url: 'https://test.example/' + id, platform }).run();
      await db.insert(schema.accounts).values({ id, siteId: id, accessToken: 'synthetic', apiToken: 'sample' }).run();
      await db.insert(schema.routeChannels).values({ id, routeId, accountId: id, priority: index }).run();
    }
    const prefer = { ...EMPTY_DOWNSTREAM_ROUTING_POLICY, protocolRouting: { protocol: 'responses', mode: 'prefer' } } as const;
    const strict = { ...EMPTY_DOWNSTREAM_ROUTING_POLICY, protocolRouting: { protocol: 'responses', mode: 'strict' } } as const;
    expect((await router.previewSelectedChannel(model, prefer))?.channel.id).toBe(103);
    expect(await router.selectPreferredChannel(model, 102, prefer)).toBeNull();
    expect((await router.selectPreferredChannel(model, 104, prefer))?.channel.id).toBe(104);
    expect(await router.selectPreferredChannel(model, 101, strict)).toBeNull();
    expect((await router.selectNextChannel(model, [103], prefer))?.channel.id).toBe(104);
    expect((await router.selectNextChannel(model, [103, 104], prefer))?.channel.id).toBe(102);
    expect((await router.selectNextChannel(model, [102, 103, 104], prefer))?.channel.id).toBe(101);
    expect(await router.selectNextChannel(model, [103, 104], strict)).toBeNull();
    for (const policy of [prefer, strict]) {
      const decisions = [
        await router.explainSelection(model, [], policy),
        await router.explainSelectionForRoute(routeId, model, [], policy),
        await router.explainSelectionRouteWide(routeId, policy),
        (await router.explainSelectionRouteWideBatch([routeId], policy))[routeId],
      ];
      for (const decision of decisions) {
        expect([103, 104]).toContain(decision.selectedChannelId);
        for (const id of [101, 102]) {
          expect(decision.candidates.find((row) => row.channelId === id)).toMatchObject({
            reason: expect.stringContaining('responses'), eligible: policy === prefer, probability: 0,
          });
        }
      }
    }
    expect([103, 104]).toContain((await router.selectChannel(model, strict))?.channel.id);
    const denied = { ...strict, supportedModels: ['another-model'] };
    expect((await router.explainSelection(model, [], denied)).selectedChannelId).toBeUndefined();
  });

  it('查找列表来源只在实际使用的原生通道之间抽取一次权重', async () => {
    const { supportsPublicGeminiModelList } = await import('./channelProtocolSupport.js');
    const router = new TokenRouter();
    await db.insert(schema.tokenRoutes).values([
      { id: 1, modelPattern: 'first' }, { id: 2, modelPattern: 'second' },
    ]).run();
    for (const [index, platform] of ['openai', 'antigravity', 'gemini', 'gemini'].entries()) {
      const id = index + 1;
      await db.insert(schema.sites).values({ id, name: platform, url: 'https://test.example/' + id, platform }).run();
      await db.insert(schema.accounts).values({ id, siteId: id, accessToken: 'synthetic', apiToken: 'sample' }).run();
      await db.insert(schema.routeChannels).values({ id, routeId: id === 1 ? 1 : 2, accountId: id, weight: id === 4 ? 90 : 10 }).run();
    }
    const random = vi.spyOn(Math, 'random').mockReturnValue(0.5);
    try {
      const source = await router.selectModelListSource(['first', 'second'], EMPTY_DOWNSTREAM_ROUTING_POLICY, [], supportsPublicGeminiModelList);
      expect(source).toMatchObject({ model: 'second', selected: { channel: { id: 4 } } });
      expect(random).toHaveBeenCalledTimes(1);
    } finally { random.mockRestore(); }
  });

  it('同档保留权重和优先级，固定随机数复现旧选择，选路和计数仅读缓存', async () => {
    const model = 'weighted-test';
    const routeId = 72;
    const router = new TokenRouter();
    await db.insert(schema.tokenRoutes).values({ id: routeId, modelPattern: model }).run();
    for (const [id, priority, weight] of [[201, 0, 10], [202, 0, 90], [203, 1, 1000]]) {
      await db.insert(schema.sites).values({ id, name: model, url: 'https://test.example/' + id, platform: 'codex' }).run();
      await db.insert(schema.accounts).values({ id, siteId: id, accessToken: 'synthetic', apiToken: 'sample' }).run();
      await db.insert(schema.routeChannels).values({ id, routeId, accountId: id, priority, weight }).run();
    }
    const random = vi.spyOn(Math, 'random');
    const pricing = await import('./modelPricingService.js');
    const fetchCatalog = vi.spyOn(pricing, 'fetchModelPricingCatalog');
    const refreshCatalog = vi.spyOn(pricing, 'refreshModelPricingCatalog');
    try {
      const original = await router.explainSelection(model);
      for (const mode of ['default', 'prefer', 'strict'] as const) {
        const policy = { ...EMPTY_DOWNSTREAM_ROUTING_POLICY, protocolRouting: { mode, protocol: 'responses' as const } };
        const decision = await router.explainSelection(model, [], policy);
        expect(decision.candidates.map((row) => row.probability)).toEqual(original.candidates.map((row) => row.probability));
        for (const [fraction, expected] of [[0, 201], [0.5, 202], [0.99, 202]]) {
          random.mockReturnValue(fraction);
          expect((await router.previewSelectedChannel(model, policy))?.channel.id).toBe(expected);
        }
        expect((await router.countModelProtocolChannels([model], policy))[model].responses.supported).toBe(3);
        expect((await router.selectNextChannel(model, [201, 202], policy))?.channel.id).toBe(203);
      }
      expect(fetchCatalog).not.toHaveBeenCalled();
      expect(refreshCatalog).not.toHaveBeenCalled();
    } finally {
      random.mockRestore();
      fetchCatalog.mockRestore();
      refreshCatalog.mockRestore();
    }
  });

  it('counts only distinct eligible channels per actual model and downstream policy', async () => {
    const { recordUpstreamEndpointSuccess, resetUpstreamEndpointRuntimeState } = await import('./upstreamEndpointRuntimeMemory.js');
    const site = await db.insert(schema.sites).values({
      name: 'gateway', url: 'https://gateway.example', platform: 'new-api', status: 'active',
    }).returning().get();
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'model-*', enabled: true }).returning().get();
    for (const username of ['first', 'second', 'disabled', 'restricted']) {
      const account = await db.insert(schema.accounts).values({
        username, siteId: site.id, accessToken: 'synthetic', apiToken: 'sample', status: 'active', identityRevision: 2,
      }).returning().get();
      const token = await db.insert(schema.accountTokens).values({
        accountId: account.id, accountIdentityRevision: account.identityRevision, name: username, token: 'synthetic',
        modelAllowlist: username === 'restricted' ? JSON.stringify(['other']) : null,
      }).returning().get();
      await db.insert(schema.routeChannels).values({
        routeId: route.id, accountId: account.id, tokenId: token.id, enabled: username !== 'disabled',
      }).run();
      if (username === 'first' || username === 'second') recordUpstreamEndpointSuccess({
        siteId: site.id, accountId: account.id, modelName: 'model-a', downstreamFormat: 'responses', endpoint: 'responses',
        identityRevision: username === 'first' ? account.identityRevision : 1,
      });
    }
    const router = new TokenRouter();
    const counts = await router.countModelProtocolChannels(['model-a', 'model-b', 'model-a'], {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY, supportedModels: ['model-a'],
    });
    resetUpstreamEndpointRuntimeState();
    expect(counts['model-a'].responses).toEqual({ supported: 1, unknown: 1, unsupported: 0 });
    expect(counts['model-a'].chat).toEqual({ supported: 0, unknown: 2, unsupported: 0 });
    expect(counts['model-b'].responses).toEqual({ supported: 0, unknown: 0, unsupported: 0 });
    const blocked = await router.countModelProtocolChannels(['model-a'], {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY, excludedSiteIds: [site.id],
    });
    expect(blocked['model-a'].chat.unknown).toBe(0);
  });

  it('excludes OpenRouter management keys from protocol counts but includes distinct model keys', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'router', url: 'https://router.example', platform: 'openrouter', status: 'active',
    }).returning().get();
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'model-a', enabled: true }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'router', accessToken: 'management-only', apiToken: 'management-only', status: 'active',
    }).returning().get();
    const channel = { routeId: route.id, accountId: account.id, enabled: true };
    await db.insert(schema.routeChannels).values(channel).run();
    for (const token of ['management-only', 'model-key']) {
      const row = await db.insert(schema.accountTokens).values({
        accountId: account.id, name: token, token,
      }).returning().get();
      await db.insert(schema.routeChannels).values({ ...channel, tokenId: row.id }).run();
    }
    const router = new TokenRouter();
    const counts = await router.countModelProtocolChannels(['model-a']);
    for (const count of Object.values(counts['model-a'])) {
      expect(count).toEqual({ supported: 0, unknown: 1, unsupported: 0 });
    }
    expect((await router.selectChannel('model-a'))?.tokenValue).toBe('model-key');
  });

  it('respects allowedRouteIds when selecting channels', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-a',
      url: 'https://a.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-a',
      accessToken: 'access-a',
      apiToken: 'sk-a',
      status: 'active',
    }).returning().get();

    const routeAllowed = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-6',
      enabled: true,
    }).returning().get();

    const routeBlocked = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: routeAllowed.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).run();

    await db.insert(schema.routeChannels).values({
      routeId: routeBlocked.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).run();

    const router = new TokenRouter();

    const allowedPick = await router.selectChannel('claude-opus-4-6', {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      allowedRouteIds: [routeAllowed.id],
      supportedModels: [],
      siteWeightMultipliers: {},
    });
    const blockedPick = await router.selectChannel('gpt-4o-mini', {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      allowedRouteIds: [routeAllowed.id],
      supportedModels: [],
      siteWeightMultipliers: {},
    });

    expect(allowedPick).toBeTruthy();
    expect(allowedPick?.channel.routeId).toBe(routeAllowed.id);
    expect(blockedPick).toBeNull();
  });

  it('rejects route selection when both supportedModels and allowedRouteIds are empty', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-deny-all',
      url: 'https://deny-all.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-deny-all',
      accessToken: 'access-deny-all',
      apiToken: 'sk-deny-all',
      status: 'active',
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).run();

    const router = new TokenRouter();
    const deniedPick = await router.selectChannel('gpt-4o-mini', {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      denyAllWhenEmpty: true,
    });

    expect(deniedPick).toBeNull();
  });

  it('applies site weight multipliers to probability explanation', async () => {
    const siteHigh = await db.insert(schema.sites).values({
      name: 'high-site',
      url: 'https://high.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const siteLow = await db.insert(schema.sites).values({
      name: 'low-site',
      url: 'https://low.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const accountHigh = await db.insert(schema.accounts).values({
      siteId: siteHigh.id,
      username: 'user-high',
      accessToken: 'access-high',
      apiToken: 'sk-high',
      status: 'active',
      unitCost: 1,
      balance: 100,
    }).returning().get();

    const accountLow = await db.insert(schema.accounts).values({
      siteId: siteLow.id,
      username: 'user-low',
      accessToken: 'access-low',
      apiToken: 'sk-low',
      status: 'active',
      unitCost: 1,
      balance: 100,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-sonnet-4-6',
      enabled: true,
    }).returning().get();

    const channelHigh = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountHigh.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();

    const channelLow = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountLow.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();

    const router = new TokenRouter();
    const decision = await router.explainSelectionForRoute(
      route.id,
      'claude-sonnet-4-6',
      [],
      {
        ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
        allowedRouteIds: [route.id],
        supportedModels: [],
        siteWeightMultipliers: {
          [siteHigh.id]: 4,
          [siteLow.id]: 1,
        },
      },
    );

    const highCandidate = decision.candidates.find((candidate) => candidate.channelId === channelHigh.id);
    const lowCandidate = decision.candidates.find((candidate) => candidate.channelId === channelLow.id);

    expect(highCandidate).toBeTruthy();
    expect(lowCandidate).toBeTruthy();
    expect((highCandidate?.probability || 0)).toBeGreaterThan(lowCandidate?.probability || 0);
  });

  it('combines site global weight with downstream site multiplier', async () => {
    const siteGlobalHigh = await db.insert(schema.sites).values({
      name: 'global-high-site',
      url: 'https://global-high.example.com',
      platform: 'new-api',
      status: 'active',
      globalWeight: 3,
    }).returning().get();

    const siteGlobalLow = await db.insert(schema.sites).values({
      name: 'global-low-site',
      url: 'https://global-low.example.com',
      platform: 'new-api',
      status: 'active',
      globalWeight: 1,
    }).returning().get();

    const accountGlobalHigh = await db.insert(schema.accounts).values({
      siteId: siteGlobalHigh.id,
      username: 'user-global-high',
      accessToken: 'access-global-high',
      apiToken: 'sk-global-high',
      status: 'active',
      unitCost: 1,
      balance: 100,
    }).returning().get();

    const accountGlobalLow = await db.insert(schema.accounts).values({
      siteId: siteGlobalLow.id,
      username: 'user-global-low',
      accessToken: 'access-global-low',
      apiToken: 'sk-global-low',
      status: 'active',
      unitCost: 1,
      balance: 100,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5-mini',
      enabled: true,
    }).returning().get();

    const highChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountGlobalHigh.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();

    const lowChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountGlobalLow.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();

    const router = new TokenRouter();
    const decision = await router.explainSelectionForRoute(
      route.id,
      'gpt-5-mini',
      [],
      {
        ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
        allowedRouteIds: [route.id],
        supportedModels: [],
        siteWeightMultipliers: {
          [siteGlobalHigh.id]: 0.5,
          [siteGlobalLow.id]: 1,
        },
      },
    );

    const highCandidate = decision.candidates.find((candidate) => candidate.channelId === highChannel.id);
    const lowCandidate = decision.candidates.find((candidate) => candidate.channelId === lowChannel.id);

    expect(highCandidate).toBeTruthy();
    expect(lowCandidate).toBeTruthy();
    // combined multiplier: high=3*0.5=1.5, low=1*1=1
    expect((highCandidate?.probability || 0)).toBeGreaterThan(lowCandidate?.probability || 0);
  });

  it('supports union semantics between supportedModels and allowedRouteIds', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-union',
      url: 'https://union.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-union',
      accessToken: 'access-union',
      apiToken: 'sk-union',
      status: 'active',
    }).returning().get();

    const claudeGroupRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 're:^claude-(opus|sonnet)-4-6$',
      enabled: true,
    }).returning().get();

    const gptExactRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: claudeGroupRoute.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).run();

    await db.insert(schema.routeChannels).values({
      routeId: gptExactRoute.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).run();

    const router = new TokenRouter();
    const policy = {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      allowedRouteIds: [claudeGroupRoute.id],
      supportedModels: ['gpt-4o-mini'],
      siteWeightMultipliers: {},
    };

    const claudePick = await router.selectChannel('claude-opus-4-6', policy);
    const gptPick = await router.selectChannel('gpt-4o-mini', policy);

    expect(claudePick?.channel.routeId).toBe(claudeGroupRoute.id);
    expect(gptPick?.channel.routeId).toBe(gptExactRoute.id);
  });

  it('excludes candidates from excluded sites before route selection', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-excluded',
      url: 'https://excluded.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-excluded',
      accessToken: 'access-excluded',
      apiToken: 'sk-excluded',
      status: 'active',
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();

    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();

    const router = new TokenRouter();
    const policy: DownstreamRoutingPolicy = {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      allowedRouteIds: [route.id],
      excludedSiteIds: [site.id],
    };

    const pick = await router.selectChannel('gpt-4o-mini', policy);
    const decision = await router.explainSelectionForRoute(route.id, 'gpt-4o-mini', [], policy);
    const candidate = decision.candidates.find((item) => item.channelId === channel.id);

    expect(pick).toBeNull();
    expect(candidate?.eligible).toBe(false);
    expect(candidate?.reason).toContain('站点已被下游密钥排除');
  });

  it('excludes explicitly bound tokens by downstream credential refs', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-token',
      url: 'https://token.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const blockedAccount = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-blocked',
      accessToken: 'access-blocked',
      apiToken: 'sk-blocked-default',
      status: 'active',
    }).returning().get();
    const allowedAccount = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-allowed',
      accessToken: 'access-allowed',
      apiToken: 'sk-allowed-default',
      status: 'active',
    }).returning().get();

    const blockedToken = await db.insert(schema.accountTokens).values({
      accountId: blockedAccount.id,
      name: 'blocked-token',
      token: 'sk-blocked-token',
      enabled: true,
      isDefault: true,
      valueStatus: 'ready',
    }).returning().get();
    const allowedToken = await db.insert(schema.accountTokens).values({
      accountId: allowedAccount.id,
      name: 'allowed-token',
      token: 'sk-allowed-token',
      enabled: true,
      isDefault: true,
      valueStatus: 'ready',
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-sonnet-4-6',
      enabled: true,
    }).returning().get();

    const blockedChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: blockedAccount.id,
      tokenId: blockedToken.id,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();
    const allowedChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: allowedAccount.id,
      tokenId: allowedToken.id,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();

    const router = new TokenRouter();
    const policy: DownstreamRoutingPolicy = {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      allowedRouteIds: [route.id],
      excludedCredentialRefs: [
        { kind: 'account_token', siteId: site.id, accountId: blockedAccount.id, tokenId: blockedToken.id },
      ],
    };

    const pick = await router.selectChannel('claude-sonnet-4-6', policy);
    const decision = await router.explainSelectionForRoute(route.id, 'claude-sonnet-4-6', [], policy);
    const blockedCandidate = decision.candidates.find((item) => item.channelId === blockedChannel.id);
    const allowedCandidate = decision.candidates.find((item) => item.channelId === allowedChannel.id);

    expect(pick?.channel.id).toBe(allowedChannel.id);
    expect(blockedCandidate?.eligible).toBe(false);
    expect(blockedCandidate?.reason).toContain('API Key/令牌已被下游密钥排除');
    expect(allowedCandidate?.eligible).toBe(true);
  });

  it.each([null, 'codex'])('未绑定通道仅在实际使用被排除的默认令牌时失效（OAuth=%s）', async (oauthProvider) => {
    await db.insert(schema.sites).values({ id: 1, name: 'local', url: 'http://127.0.0.1', platform: 'new-api' }).run();
    await db.insert(schema.accounts).values({
      id: 1, siteId: 1, accessToken: 'session', apiToken: 'model-key', oauthProvider,
    }).run();
    await db.insert(schema.accountTokens).values({
      id: 22, accountId: 1, name: 'default', token: 'model-key', isDefault: true,
    }).run();
    await db.insert(schema.tokenRoutes).values({ id: 10, modelPattern: 'model-a' }).run();
    await db.insert(schema.routeChannels).values({ id: 101, routeId: 10, accountId: 1, manualOverride: true }).run();

    const router = new TokenRouter();
    const policy: DownstreamRoutingPolicy = {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      excludedCredentialRefs: [{ kind: 'account_token', siteId: 1, accountId: 1, tokenId: 22 }],
    };
    expect((await router.previewSelectedChannel('model-a'))?.channel.id).toBe(101);
    const expected = oauthProvider ? 101 : null;
    expect((await router.previewSelectedChannel('model-a', policy))?.channel.id ?? null).toBe(expected);
    expect((await router.selectPreferredChannel('model-a', 101, policy))?.channel.id ?? null).toBe(expected);
    const decision = await router.explainSelectionForRoute(10, 'model-a', [], policy);
    expect(decision.candidates).toMatchObject([{ channelId: 101, eligible: expected !== null }]);
  });

  it.each([false, true])('OAuth 按实际凭据应用模型限制（访问令牌与默认 Key 相同=%s）', async (sameKey) => {
    const model = 'model-a';
    await db.insert(schema.sites).values({ id: 1, name: 'local', url: 'http://127.0.0.1', platform: 'codex' }).run();
    await db.insert(schema.accounts).values({
      id: 1, siteId: 1, oauthProvider: 'codex', accessToken: sameKey ? 'model-key' : 'oauth-access', apiToken: 'model-key',
    }).run();
    await db.insert(schema.accountTokens).values([
      { id: 21, accountId: 1, name: 'old', token: 'model-key' },
      { id: 22, accountId: 1, name: 'default', token: 'model-key', isDefault: true, modelAllowlist: '["other"]' },
    ]).run();
    await db.insert(schema.tokenRoutes).values({ id: 10, modelPattern: model }).run();
    const channels = [null, 22].map((tokenId, index) => ({
      id: 101 + index, accountId: 1, tokenId, sourceModel: null, priority: 0, weight: 1, enabled: true,
    }));
    await db.insert(schema.routeChannels).values(channels.map((channel) => ({ ...channel, routeId: 10 }))).run();

    const router = new TokenRouter();
    const selected = await router.selectChannel(model);
    const preview = await router.previewRouteDraft({
      model, iterations: 1,
      route: { id: 10, modelPattern: model, routeMode: 'pattern', sourceRouteIds: [], enabled: true, channels },
    });
    expect({
      selected: selected?.channel.id, draft: preview.decision.candidates.map((row) => row.eligible),
    }).toEqual({ selected: sameKey ? undefined : 101, draft: [!sameKey, false] });
    if (!sameKey) expect(selected).toMatchObject({ tokenValue: 'oauth-access', token: null, sourceSnapshot: { tokenId: null } });
  });

  it('切换同值默认令牌后，选路和预览使用新令牌的限制，显式绑定仍按原令牌判断', async () => {
    const { setAdminDefaultToken } = await import('./accountTokenAdminService.js');
    const model = 'model-a';
    await db.insert(schema.sites).values({ id: 1, name: 'local', url: 'http://127.0.0.1', platform: 'new-api' }).run();
    await db.insert(schema.accounts).values({ id: 1, siteId: 1, accessToken: 'session', apiToken: 'same-key' }).run();
    await db.insert(schema.accountTokens).values([
      { id: 21, accountId: 1, name: 'old', token: 'same-key', isDefault: true, modelAllowlist: '["other"]' },
      { id: 22, accountId: 1, name: 'chosen', token: 'same-key', modelAllowlist: '["model-a"]' },
    ]).run();
    await db.insert(schema.tokenRoutes).values({ id: 10, modelPattern: model }).run();
    await db.insert(schema.routeChannels).values({ id: 101, routeId: 10, accountId: 1, manualOverride: true }).run();

    const router = new TokenRouter();
    expect(await router.previewSelectedChannel(model)).toBeNull();
    await setAdminDefaultToken({ accountId: 1, id: 22, expectedRevision: 1, expectedIdentityRevision: 1 });
    expect((await router.selectChannel(model))?.token?.id).toBe(22);
    expect(await router.previewSelectedChannel(model, {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      excludedCredentialRefs: [{ kind: 'account_token', siteId: 1, accountId: 1, tokenId: 22 }],
    })).toBeNull();

    const channel = { id: 101, accountId: 1, sourceModel: null, priority: 0, weight: 1, enabled: true };
    const preview = await router.previewRouteDraft({
      model, iterations: 1,
      route: {
        id: 10, modelPattern: model, routeMode: 'pattern', routingStrategy: 'weighted', sourceRouteIds: [], enabled: true,
        channels: [{ ...channel, tokenId: null }, { ...channel, id: 'bound', tokenId: 21 }],
      },
    });
    expect(preview.decision.candidates).toMatchObject([{ channelId: 101, eligible: true }, { eligible: false }]);
  });

  it('excludes default api key channels by downstream credential refs', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-default',
      url: 'https://default.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const blockedAccount = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-blocked',
      accessToken: 'access-blocked',
      apiToken: 'sk-blocked-default',
      status: 'active',
    }).returning().get();
    const allowedAccount = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-allowed',
      accessToken: 'access-allowed',
      apiToken: 'sk-allowed-default',
      status: 'active',
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5-mini',
      enabled: true,
    }).returning().get();

    const blockedChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: blockedAccount.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();
    const allowedChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: allowedAccount.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
    }).returning().get();

    const router = new TokenRouter();
    const policy: DownstreamRoutingPolicy = {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      allowedRouteIds: [route.id],
      excludedCredentialRefs: [
        { kind: 'default_api_key', siteId: site.id, accountId: blockedAccount.id },
      ],
    };

    const pick = await router.selectChannel('gpt-5-mini', policy);
    const decision = await router.explainSelectionForRoute(route.id, 'gpt-5-mini', [], policy);
    const blockedCandidate = decision.candidates.find((item) => item.channelId === blockedChannel.id);

    expect(pick?.channel.id).toBe(allowedChannel.id);
    expect(blockedCandidate?.eligible).toBe(false);
    expect(blockedCandidate?.reason).toContain('API Key/令牌已被下游密钥排除');
  });
});
