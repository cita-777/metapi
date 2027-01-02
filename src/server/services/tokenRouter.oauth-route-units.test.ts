import '../test-fixtures/isolatedDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { db, schema, switchRuntimeDatabase } from '../db/index.js';
import { EMPTY_DOWNSTREAM_ROUTING_POLICY } from './downstreamPolicyTypes.js';
import { TokenRouter, invalidateTokenRouterCache, __tokenRouterTestUtils as tokenRouterTestUtils } from './tokenRouter.js';

describe('TokenRouter oauth route units', () => {
  beforeAll(async () => {
    await switchRuntimeDatabase('sqlite', '');
  });

  beforeEach(async () => {
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.oauthRouteUnitMembers).run();
    await db.delete(schema.oauthRouteUnits).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    invalidateTokenRouterCache();
  });

  afterAll(() => {
    invalidateTokenRouterCache();
  });

  async function createRoundRobinPool() {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rr-a@example.com',
      accessToken: 'oauth-access-token-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-rr-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-rr-a', email: 'rr-a@example.com' },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rr-b@example.com',
      accessToken: 'oauth-access-token-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-rr-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-rr-b', email: 'rr-b@example.com' },
      }),
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.4',
      enabled: true,
    }).returning().get();
    const routeUnit = await db.insert(schema.oauthRouteUnits).values({
      siteId: site.id,
      provider: 'codex',
      name: 'Codex RR Pool',
      strategy: 'round_robin',
      enabled: true,
    }).returning().get();
    await db.insert(schema.oauthRouteUnitMembers).values([
      { unitId: routeUnit.id, accountId: accountA.id, sortOrder: 0 },
      { unitId: routeUnit.id, accountId: accountB.id, sortOrder: 1 },
    ]).run();
    await db.insert(schema.modelAvailability).values([
      { accountId: accountA.id, modelName: 'gpt-5.4', available: true },
      { accountId: accountB.id, modelName: 'gpt-5.4', available: true },
    ]).run();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountA.id,
      tokenId: null,
      oauthRouteUnitId: routeUnit.id,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    const draftChannel = {
      id: channel.id, accountId: accountA.id, oauthRouteUnitId: channel.oauthRouteUnitId,
      tokenId: null, sourceModel: null, priority: 0, weight: 10, enabled: true,
    };
    return { site, channel, routeUnit, draftChannel, accountA, accountB, router: new TokenRouter() };
  }

  it('并发回写累加通道统计，只给实际使用的池成员计数', async () => {
    const { channel, router, accountA, accountB } = await createRoundRobinPool();
    await Promise.all([
      router.recordSuccess(channel.id, 30, 0.25, 'gpt-5.4', accountB.id),
      router.recordSuccess(channel.id, 50, 0.5, 'gpt-5.4', accountB.id),
    ]);
    const totals = { successCount: 2, totalLatencyMs: 80, totalCost: 0.75 };
    const saved = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channel.id)).get();
    expect(saved).toMatchObject(totals);
    const members = await db.select().from(schema.oauthRouteUnitMembers).orderBy(schema.oauthRouteUnitMembers.sortOrder).all();
    expect(members).toMatchObject([
      { accountId: accountA.id, successCount: 0, totalLatencyMs: 0, totalCost: 0 },
      { accountId: accountB.id, ...totals },
    ]);
  });

  it('停用的池不能经普通、首选和列表请求派发，恢复后继续轮询', async () => {
    const { channel, routeUnit, draftChannel, router, accountA, accountB } = await createRoundRobinPool();
    const model = 'gpt-5.4';
    const setEnabled = async (enabled: boolean) => {
      await db.update(schema.oauthRouteUnits).set({ enabled })
        .where(eq(schema.oauthRouteUnits.id, routeUnit.id)).run();
      invalidateTokenRouterCache();
    };
    expect((await router.selectChannel(model))?.account.id).toBe(accountA.id);
    await setEnabled(false);
    const preview = await router.previewRouteDraft({
      model, iterations: 3, route: {
        id: channel.routeId, modelPattern: model, enabled: true, routeMode: 'pattern',
        sourceRouteIds: [], channels: [draftChannel],
      },
    });
    expect(preview.counts).toEqual({});
    expect((await router.explainSelection(model)).candidates).toMatchObject([{
      eligible: false, probability: 0, reason: '路由池已停用或不存在',
    }]);
    expect((await router.countModelProtocolChannels([model]))[model].responses.supported).toBe(0);
    expect(await router.selectChannel(model)).toBeNull();
    expect(await router.selectPreferredChannel(model, channel.id)).toBeNull();
    expect(await router.selectPreferredChannel(model, channel.id, undefined, [], { pinnedAccountId: accountA.id })).toBeNull();
    expect(await router.selectModelListSource([model], EMPTY_DOWNSTREAM_ROUTING_POLICY, [], () => true)).toBeNull();
    await setEnabled(true);
    expect((await router.selectChannel(model))?.account.id).toBe(accountB.id);
  });

  it('多个模型和群组共用一个池时立即同步轮询、冷却和恢复', async () => {
    withConfig({ tokenRouterCacheTtlMs: 60_000 });
    const { channel, accountA, accountB, router } = await createRoundRobinPool();
    const source = 'gpt-5.4';
    const sibling = await db.insert(schema.tokenRoutes).values({ modelPattern: 'another-model' }).returning().get();
    await db.insert(schema.routeChannels).values({
      routeId: sibling.id, accountId: accountA.id, oauthRouteUnitId: channel.oauthRouteUnitId,
    }).run();
    const group = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'shared-group', displayName: 'shared-group', routeMode: 'explicit_group',
    }).returning().get();
    await db.insert(schema.routeGroupSources).values({ groupRouteId: group.id, sourceRouteId: channel.routeId }).run();
    async function expectMember(id: number | undefined) {
      for (const model of [source, sibling.modelPattern, group.modelPattern]) {
        expect((await router.previewSelectedChannel(model))?.account.id, model).toBe(id);
      }
    }

    await expectMember(accountA.id);
    expect((await router.selectChannel(source))?.account.id).toBe(accountA.id);
    await expectMember(accountB.id);

    const limit = { status: 429, errorText: 'rate limit exceeded' };
    await router.recordFailure(channel.id, limit, accountB.id);
    await expectMember(accountA.id);
    await router.recordProbeSuccess(channel.id, 10, source, accountB.id);
    await expectMember(accountB.id);
    expect((await router.selectChannel(group.modelPattern))?.account.id).toBe(accountB.id);

    await router.recordFailure(channel.id, limit, accountA.id);
    await router.recordFailure(channel.id, limit, accountB.id);
    await expectMember(undefined);
    await router.recordSuccess(channel.id, 20, 0.01, source, accountA.id);
    await expectMember(accountA.id);
  });

  it.each(['pattern', 'explicit_group'] as const)('%s 的显示名预览和派发都按来源模型筛选池成员', async (routeMode) => {
    const { recordUpstreamEndpointFailure, resetUpstreamEndpointRuntimeState } = await import('./upstreamEndpointRuntimeMemory.js');
    const { site, accountA, accountB, channel, draftChannel, router } = await createRoundRobinPool();
    const model = 'gpt-5.4';
    const displayName = 'public';
    const grouped = routeMode === 'explicit_group';
    const modelPattern = grouped ? 'group' : model;
    let id = channel.routeId;
    if (grouped) {
      const group = await db.insert(schema.tokenRoutes).values({ modelPattern, displayName, routeMode }).returning().get();
      id = group.id;
      await db.insert(schema.routeGroupSources).values({ groupRouteId: id, sourceRouteId: channel.routeId }).run();
    } else {
      await db.update(schema.tokenRoutes).set({ displayName }).where(eq(schema.tokenRoutes.id, id)).run();
    }
    const route = {
      id, modelPattern, displayName, routeMode, enabled: true,
      sourceRouteIds: grouped ? [channel.routeId] : [], channels: grouped ? [] : [draftChannel],
    };
    const strict = { ...EMPTY_DOWNSTREAM_ROUTING_POLICY, protocolRouting: { mode: 'strict', protocol: 'responses' } } as const;
    try {
      const reject = (account: typeof accountA) => recordUpstreamEndpointFailure({
        siteId: site.id, accountId: account.id, identityRevision: account.identityRevision, modelName: model,
        endpoint: 'responses', downstreamFormat: 'responses', status: 404, errorText: 'Cannot POST /v1/responses',
      });
      reject(accountA);
      expect((await router.countModelProtocolChannels([model]))[model].responses.supported).toBe(1);
      const preview = await router.previewRouteDraft({ model: displayName, iterations: 1, route }, strict);
      const decision = await router.explainSelection(displayName, [], strict);
      const selected = await router.selectChannel(displayName, strict);
      expect(selected).toMatchObject({ actualModel: model, account: { id: accountB.id } });
      expect(decision).toMatchObject({ actualModel: model, selectedAccountId: accountB.id });
      expect(preview.decision).toMatchObject({ actualModel: model, selectedAccountId: accountB.id });
      if (!grouped) {
        const edited = await router.previewRouteDraft({
          model: displayName, iterations: 1, route: { ...route, modelMapping: JSON.stringify({ [model]: 'edited' }) },
        });
        expect(edited.decision.actualModel).toBe('edited');
      }
      expect((await router.selectPreferredChannel(model, channel.id, strict))?.account.id).toBe(accountB.id);
      reject(accountB);
      expect((await router.countModelProtocolChannels([model]))[model].responses.unsupported).toBe(1);
      expect(await router.selectChannel(model, strict)).toBeNull();
    } finally { resetUpstreamEndpointRuntimeState(); }
  });

  it.each([
    { tokenId: 22, useAccessToken: false, eligible: false },
    { tokenId: 21, useAccessToken: false, eligible: true },
    { tokenId: 22, useAccessToken: true, eligible: true },
  ])('池成员按实际凭据排除令牌 $tokenId（使用访问令牌=$useAccessToken）', async ({ tokenId, useAccessToken, eligible }) => {
    const accessToken = useAccessToken ? 'separate-access' : '';
    const { accountA, accountB, channel, draftChannel, router, site } = await createRoundRobinPool();
    const model = 'gpt-5.4';
    // 只让非外层账号 B 参与，避免轮询掩盖排除失效。
    await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, accountA.id)).run();
    await db.update(schema.accounts).set({ accessToken, apiToken: 'model-key' }).where(eq(schema.accounts.id, accountB.id)).run();
    await db.insert(schema.accountTokens).values([
      { id: 21, accountId: accountB.id, name: 'old', token: 'model-key' },
      { id: 22, accountId: accountB.id, name: 'default', token: 'model-key', isDefault: true },
    ]).run();
    const policy = {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      excludedCredentialRefs: [{ kind: 'account_token' as const, siteId: site.id, accountId: accountB.id, tokenId }],
    };
    expect(await router.previewSelectedChannel(model)).toMatchObject({
      account: { id: accountB.id }, token: null, tokenValue: accessToken || 'model-key',
    });
    const selected = await router.selectChannel(model, policy);
    const preview = await router.previewRouteDraft({
      model, iterations: 1,
      route: {
        id: channel.routeId, modelPattern: model, routeMode: 'pattern', sourceRouteIds: [], enabled: true,
        channels: [draftChannel],
      },
    }, policy);
    expect(selected?.account.id).toBe(eligible ? accountB.id : undefined);
    expect(preview.decision.selectedAccountId).toBe(selected?.account.id);
    expect(preview.decision.candidates).toMatchObject([{ channelId: channel.id, eligible }]);
  });

  it.each(['weighted', 'round_robin', 'stable_first'])('%s 解释选中成员但不推进池内轮询', async (routingStrategy) => {
    const { router, channel, accountA, accountB } = await createRoundRobinPool();
    await db.update(schema.tokenRoutes).set({ routingStrategy }).where(eq(schema.tokenRoutes.id, channel.routeId)).run();
    const model = 'gpt-5.4';
    const first = await router.selectChannel(model);
    const decision = await router.explainSelection(model);
    const preview = await router.previewSelectedChannel(model);
    const second = await router.selectChannel(model);

    expect(first).toMatchObject({ channel: { id: channel.id }, account: { id: accountA.id } });
    expect(second).toMatchObject({ channel: { id: channel.id }, account: { id: accountB.id } });
    expect(preview?.account.id).toBe(accountB.id);
    expect(decision.selectedAccountId).toBe(accountB.id);
    expect(decision.candidates).toMatchObject([{ channelId: channel.id, accountId: accountB.id, username: accountB.username }]);
  });

  it('sticks to the same oauth route unit member until it becomes unavailable', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'sticky-a@example.com',
      accessToken: 'oauth-access-token-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-sticky-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-sticky-a', email: 'sticky-a@example.com' },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'sticky-b@example.com',
      accessToken: 'oauth-access-token-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-sticky-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-sticky-b', email: 'sticky-b@example.com' },
      }),
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.4',
      routingStrategy: 'stable_first',
      enabled: true,
    }).returning().get();
    const routeUnit = await db.insert(schema.oauthRouteUnits).values({
      siteId: site.id,
      provider: 'codex',
      name: 'Codex Sticky Pool',
      strategy: 'stick_until_unavailable',
      enabled: true,
    }).returning().get();
    await db.insert(schema.oauthRouteUnitMembers).values([
      { unitId: routeUnit.id, accountId: accountA.id, sortOrder: 0 },
      { unitId: routeUnit.id, accountId: accountB.id, sortOrder: 1 },
    ]).run();
    await db.insert(schema.modelAvailability).values([
      { accountId: accountA.id, modelName: 'gpt-5.4', available: true },
      { accountId: accountB.id, modelName: 'gpt-5.4', available: true },
    ]).run();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountA.id,
      tokenId: null,
      oauthRouteUnitId: routeUnit.id,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    const router = new TokenRouter();
    const first = await router.selectChannel('gpt-5.4');
    const second = await router.selectChannel('gpt-5.4');
    expect(first?.account.id).toBe(accountA.id);
    expect(second?.account.id).toBe(accountA.id);

    await router.recordFailure(channel.id, { status: 503, errorText: 'unavailable' }, accountA.id);
    const third = await router.selectChannel('gpt-5.4');
    expect(third?.channel.id).toBe(channel.id);
    expect(third?.account.id).toBe(accountB.id);
  });

  it('keeps unrelated stable-first cache entries when pooled member state updates', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'cache-a@example.com',
      accessToken: 'oauth-cache-access-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-cache-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-cache-a', email: 'cache-a@example.com' },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'cache-b@example.com',
      accessToken: 'oauth-cache-access-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-cache-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-cache-b', email: 'cache-b@example.com' },
      }),
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.4',
      routingStrategy: 'weighted',
      enabled: true,
    }).returning().get();
    const routeUnit = await db.insert(schema.oauthRouteUnits).values({
      siteId: site.id,
      provider: 'codex',
      name: 'Cache Pool',
      strategy: 'round_robin',
      enabled: true,
    }).returning().get();
    await db.insert(schema.oauthRouteUnitMembers).values([
      { unitId: routeUnit.id, accountId: accountA.id, sortOrder: 0 },
      { unitId: routeUnit.id, accountId: accountB.id, sortOrder: 1 },
    ]).run();
    await db.insert(schema.modelAvailability).values([
      { accountId: accountA.id, modelName: 'gpt-5.4', available: true },
      { accountId: accountB.id, modelName: 'gpt-5.4', available: true },
    ]).run();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountA.id,
      tokenId: null,
      oauthRouteUnitId: routeUnit.id,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    tokenRouterTestUtils.rememberStableFirstSiteSelectionForKey('999:other-model', 77);
    expect(tokenRouterTestUtils.getStableFirstRotationCacheSize()).toBe(1);

    const router = new TokenRouter();
    const selected = await router.selectChannel('gpt-5.4');
    expect(selected?.channel.id).toBe(channel.id);
    expect(tokenRouterTestUtils.getStableFirstRotationCacheSize()).toBe(1);

    await router.recordFailure(channel.id, { status: 503, errorText: 'pooled unavailable' }, accountA.id);
    expect(tokenRouterTestUtils.getStableFirstRotationCacheSize()).toBe(1);
  });

  it('fails closed when a pooled channel has no loaded members', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'missing-members@example.com',
      accessToken: 'oauth-access-token-missing-members',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-missing-members',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-missing-members', email: 'missing-members@example.com' },
      }),
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.4',
      enabled: true,
    }).returning().get();
    const routeUnit = await db.insert(schema.oauthRouteUnits).values({
      siteId: site.id,
      provider: 'codex',
      name: 'Broken Pool',
      strategy: 'round_robin',
      enabled: true,
    }).returning().get();
    await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: null,
      oauthRouteUnitId: routeUnit.id,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).run();

    const router = new TokenRouter();
    const selected = await router.selectChannel('gpt-5.4');

    expect(selected).toBeNull();
  });

  it('uses the api token fallback for pooled oauth members when the access token is blank', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fallback-a@example.com',
      accessToken: '   ',
      apiToken: 'oauth-api-token-a',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-fallback-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-fallback-a', email: 'fallback-a@example.com' },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'fallback-b@example.com',
      accessToken: 'oauth-access-token-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-fallback-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: { provider: 'codex', accountId: 'chatgpt-fallback-b', email: 'fallback-b@example.com' },
      }),
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.4',
      enabled: true,
    }).returning().get();
    const routeUnit = await db.insert(schema.oauthRouteUnits).values({
      siteId: site.id,
      provider: 'codex',
      name: 'Fallback Pool',
      strategy: 'round_robin',
      enabled: true,
    }).returning().get();
    await db.insert(schema.oauthRouteUnitMembers).values([
      { unitId: routeUnit.id, accountId: accountA.id, sortOrder: 0 },
      { unitId: routeUnit.id, accountId: accountB.id, sortOrder: 1 },
    ]).run();
    await db.insert(schema.modelAvailability).values([
      { accountId: accountA.id, modelName: 'gpt-5.4', available: true },
      { accountId: accountB.id, modelName: 'gpt-5.4', available: true },
    ]).run();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: accountA.id,
      tokenId: null,
      oauthRouteUnitId: routeUnit.id,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    await db.insert(schema.accountTokens).values({
      accountId: accountA.id, name: 'outer-key', token: 'oauth-api-token-a', isDefault: true,
    }).run();
    const router = new TokenRouter();
    // 预览不推进轮转，首次真实选路应只因排除默认 Key 而跳过 A。
    expect((await router.previewSelectedChannel('gpt-5.4'))?.account.id).toBe(accountA.id);
    const policy = {
      ...EMPTY_DOWNSTREAM_ROUTING_POLICY,
      excludedCredentialRefs: [{ kind: 'default_api_key' as const, siteId: site.id, accountId: accountA.id }],
    };
    const decision = await router.explainSelection('gpt-5.4', [], policy);
    const restricted = await router.selectChannel('gpt-5.4', policy);
    expect(restricted?.account.id).toBe(accountB.id);
    expect(decision.selectedAccountId).toBe(accountB.id);
    expect(decision.selectedLabel).toBe(`${accountB.username} @ ${site.name} / ${restricted?.tokenName}`);
    expect(decision.candidates).toMatchObject([{ accountId: accountB.id, tokenName: 'default' }]);
    expect(restricted?.tokenValue).toBe('oauth-access-token-b');

    const selected = await router.selectChannel('gpt-5.4');

    expect(selected?.channel.id).toBe(channel.id);
    expect(selected?.account.id).toBe(accountA.id);
    expect(selected?.tokenValue).toBe('oauth-api-token-a');
  });

  it.each([false, true])('池内重试只选择未在退避的成员（另一成员启用=%s）', async (hasAlternative) => {
    const { router, channel, accountA, accountB } = await createRoundRobinPool();
    const model = 'gpt-5.4';
    if (!hasAlternative) {
      await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.id, accountB.id)).run();
    }
    expect((await router.selectChannel(model))?.account.id).toBe(accountA.id);
    await router.recordFailure(channel.id, { status: 503, errorText: 'upstream unavailable' }, accountA.id);
    const decision = await router.explainSelection(model, [channel.id]);
    const failover = await router.selectNextChannel(model, [channel.id]);

    expect(decision.selectedChannelId).toBe(failover?.channel.id);
    expect(decision.selectedAccountId).toBe(failover?.account.id);
    expect(decision.candidates).toMatchObject([{
      channelId: channel.id, eligible: hasAlternative, probability: hasAlternative ? 100 : 0,
    }]);
    if (hasAlternative) {
      expect(failover?.account.id).toBe(accountB.id);
    } else {
      expect(failover).toBeNull();
      // 新请求仍可使用唯一可用的成员。
      expect((await router.previewSelectedChannel(model))?.account.id).toBe(accountA.id);
    }
  });
});
