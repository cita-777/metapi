import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { and, eq, sql } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');
type ModelServiceModule = typeof import('./modelService.js');

describe('rebuildTokenRoutesFromAvailability', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let rebuildTokenRoutesFromAvailability: ModelServiceModule['rebuildTokenRoutesFromAvailability'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const modelService = await import('./modelService.js');

    rebuildTokenRoutesFromAvailability = modelService.rebuildTokenRoutesFromAvailability;
  });

  beforeEach(async () => {
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.settings).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.siteDisabledModels).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('预设或通配同步失败时精确路由不变，修正后并发重建只创建一次', async () => {
    const { upsertSetting } = await import('../db/upsertSetting.js');
    const site = await db.insert(schema.sites).values({
      name: 'source', url: 'http://127.0.0.1', platform: 'new-api',
    }).returning().get();
    // 令牌候选先于直连候选处理，前者需要补通道，后者需要新建路由。
    const managed = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'session' }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: managed.id, name: 'default', token: 'sk-mock', isDefault: true,
    }).returning().get();
    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id, modelName: 'model-existing', available: true,
    }).run();
    const direct = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'mock-key', extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();
    await db.insert(schema.modelAvailability).values({
      accountId: direct.id, modelName: 'model-new', available: true,
    }).run();
    const existing = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'model-existing', decisionSnapshot: '{"selectedChannelId":1}',
    }).returning().get();
    const stale = await db.insert(schema.tokenRoutes).values({ modelPattern: 'model-stale' }).returning().get();
    const pattern = await db.insert(schema.tokenRoutes).values({ modelPattern: 'model-*' }).returning().get();
    await db.insert(schema.routeChannels).values({ routeId: stale.id, accountId: managed.id, tokenId: token.id }).run();
    const routes = () => db.select().from(schema.tokenRoutes).orderBy(schema.tokenRoutes.id).all();
    const channels = () => db.select().from(schema.routeChannels).orderBy(schema.routeChannels.id).all();
    const beforeRoutes = await routes();
    const beforeChannels = await channels();

    await upsertSetting('default_route_preset', 'invalid');
    await expect(rebuildTokenRoutesFromAvailability()).rejects.toThrow('默认路由预设无效');
    expect(await routes()).toEqual(beforeRoutes);
    expect(await channels()).toEqual(beforeChannels);

    await upsertSetting('default_route_preset', 'stable');
    await db.run(sql`CREATE TRIGGER fail_copy BEFORE INSERT ON route_channels WHEN NEW.source_model IS NOT NULL
      BEGIN SELECT RAISE(ABORT, 'fixture'); END`);
    try {
      await expect(rebuildTokenRoutesFromAvailability()).rejects.toThrow();
      expect(await routes()).toEqual(beforeRoutes);
      expect(await channels()).toEqual(beforeChannels);
    } finally {
      await db.run(sql`DROP TRIGGER fail_copy`);
    }
    const rebuilds = await Promise.all([
      rebuildTokenRoutesFromAvailability(),
      rebuildTokenRoutesFromAvailability({ rebuildPatternRoutes: true }),
    ]);
    expect(rebuilds).toMatchObject([
      { createdRoutes: 1, removedRoutes: 1 },
      { createdRoutes: 0, removedRoutes: 0, rebuiltPatternRoutes: 1 },
    ]);
    expect(await routes()).toMatchObject([
      { id: existing.id, decisionSnapshot: null },
      { id: pattern.id },
      { modelPattern: 'model-new', routingStrategy: 'stable_first' },
    ]);
    const rebuilt = await channels();
    expect(rebuilt).toContainEqual(expect.objectContaining({ routeId: existing.id, tokenId: token.id }));
    expect(rebuilt.filter((row) => row.routeId === pattern.id).map((row) => row.sourceModel).sort())
      .toEqual(['model-existing', 'model-new']);
  });

  it('只清理过期路由时不受新建路由的预设影响', async () => {
    const { upsertSetting } = await import('../db/upsertSetting.js');
    await upsertSetting('default_route_preset', 'invalid');
    await db.insert(schema.tokenRoutes).values({ modelPattern: 'model-stale' }).run();
    expect(await rebuildTokenRoutesFromAvailability()).toMatchObject({ createdRoutes: 0, removedRoutes: 1 });
    expect(await db.select().from(schema.tokenRoutes).all()).toEqual([]);
  });

  it('creates an exact route with an account-direct channel for apikey model availability', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'apikey-site',
      url: 'https://apikey-site.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'apikey-user',
      accessToken: '',
      apiToken: 'sk-apikey-route',
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
      latencyMs: 1200,
      checkedAt: '2026-03-08T08:00:00.000Z',
    }).run();

    const rebuild = await rebuildTokenRoutesFromAvailability();

    expect(rebuild.models).toBe(1);

    const route = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.modelPattern, 'gpt-5.2-codex'))
      .get();
    expect(route).toBeDefined();

    const channels = await db.select().from(schema.routeChannels)
      .where(and(
        eq(schema.routeChannels.routeId, route!.id),
        eq(schema.routeChannels.accountId, account.id),
      ))
      .all();

    expect(channels).toHaveLength(1);
    expect(channels[0]?.tokenId ?? null).toBeNull();
    expect(channels[0]?.manualOverride).toBe(false);
  });

  it('ignores hidden account_tokens for direct apikey connections when rebuilding routes', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'apikey-legacy-site',
      url: 'https://apikey-legacy.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'apikey-legacy-user',
      accessToken: '',
      apiToken: 'sk-direct-credential',
      status: 'active',
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    const hiddenToken = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'legacy-hidden',
      token: 'sk-hidden-legacy-token',
      source: 'legacy',
      enabled: true,
      isDefault: true,
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-4.1',
      available: true,
      latencyMs: 200,
      checkedAt: '2026-03-20T08:00:00.000Z',
    }).run();

    await db.insert(schema.tokenModelAvailability).values({
      tokenId: hiddenToken.id,
      modelName: 'gpt-4.1',
      available: true,
      latencyMs: 180,
      checkedAt: '2026-03-20T08:00:00.000Z',
    }).run();

    const rebuild = await rebuildTokenRoutesFromAvailability();

    expect(rebuild.models).toBe(1);

    const route = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.modelPattern, 'gpt-4.1'))
      .get();
    expect(route).toBeDefined();

    const channels = await db.select().from(schema.routeChannels)
      .where(and(
        eq(schema.routeChannels.routeId, route!.id),
        eq(schema.routeChannels.accountId, account.id),
      ))
      .all();

    expect(channels).toHaveLength(1);
    expect(channels[0]?.tokenId ?? null).toBeNull();
  });

  it('creates an exact route with an account-direct channel for oauth model availability', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'codex-site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-123',
          email: 'codex-user@example.com',
          planType: 'team',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
      latencyMs: 320,
      checkedAt: '2026-03-17T00:00:00.000Z',
    }).run();

    const rebuild = await rebuildTokenRoutesFromAvailability();

    expect(rebuild.models).toBe(1);

    const route = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.modelPattern, 'gpt-5.2-codex'))
      .get();
    expect(route).toBeDefined();

    const channels = await db.select().from(schema.routeChannels)
      .where(and(
        eq(schema.routeChannels.routeId, route!.id),
        eq(schema.routeChannels.accountId, account.id),
      ))
      .all();

    expect(channels).toHaveLength(1);
    expect(channels[0]?.tokenId ?? null).toBeNull();
    expect(channels[0]?.manualOverride).toBe(false);
  });

  it('creates an exact route with an account-direct channel for oauth accounts stored via structured identity columns', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'codex-site-structured',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-structured@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-structured-123',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          email: 'codex-structured@example.com',
          planType: 'team',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
      latencyMs: 320,
      checkedAt: '2026-04-01T00:00:00.000Z',
    }).run();

    const rebuild = await rebuildTokenRoutesFromAvailability();

    expect(rebuild.models).toBe(1);

    const route = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.modelPattern, 'gpt-5.2-codex'))
      .get();
    expect(route).toBeDefined();

    const channels = await db.select().from(schema.routeChannels)
      .where(and(
        eq(schema.routeChannels.routeId, route!.id),
        eq(schema.routeChannels.accountId, account.id),
      ))
      .all();

    expect(channels).toHaveLength(1);
    expect(channels[0]?.tokenId ?? null).toBeNull();
    expect(channels[0]?.manualOverride).toBe(false);
  });

  it('removes stale exact routes and keeps wildcard routes on rebuild', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-1',
      url: 'https://site-1.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-1',
      accessToken: 'access-1',
      status: 'active',
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-test',
      source: 'manual',
      enabled: true,
      isDefault: true,
    }).returning().get();

    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id,
      modelName: 'latest-model',
      available: true,
    }).run();

    const staleRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'old-model',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: staleRoute.id,
      accountId: account.id,
      tokenId: token.id,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).run();

    const wildcardRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-*',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: wildcardRoute.id,
      accountId: account.id,
      tokenId: token.id,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).run();

    const rebuild = await rebuildTokenRoutesFromAvailability();

    expect(rebuild.models).toBe(1);
    expect(rebuild.removedRoutes).toBe(1);

    const oldRoute = await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, staleRoute.id)).get();
    expect(oldRoute).toBeUndefined();

    const oldChannels = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.routeId, staleRoute.id)).all();
    expect(oldChannels).toHaveLength(0);

    const latestRoute = await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.modelPattern, 'latest-model')).get();
    expect(latestRoute).toBeDefined();
    const latestChannels = await db.select().from(schema.routeChannels)
      .where(and(eq(schema.routeChannels.routeId, latestRoute!.id), eq(schema.routeChannels.tokenId, token.id)))
      .all();
    expect(latestChannels.length).toBeGreaterThan(0);

    const wildcardRouteAfter = await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, wildcardRoute.id)).get();
    expect(wildcardRouteAfter).toBeDefined();
  });

  it('preserves mapped aliases and manual exact channels through discovery rebuilds', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'manual-source', url: 'https://manual.example.test', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'session', status: 'active',
    }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'manual', token: 'sk-manual', enabled: true,
    }).returning().get();
    const alias = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'public-alias', modelMapping: '{"public-alias":"actual-model"}',
    }).returning().get();
    const manual = await db.insert(schema.tokenRoutes).values({ modelPattern: 'manual-model' }).returning().get();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: manual.id, accountId: account.id, tokenId: token.id,
      sourceModel: 'manual-model', manualOverride: true,
    }).returning().get();

    await rebuildTokenRoutesFromAvailability();
    expect(await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, alias.id)).get()).toMatchObject({ modelMapping: alias.modelMapping });
    expect(await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channel.id)).get()).toMatchObject({ routeId: manual.id, manualOverride: true });
    await db.update(schema.routeChannels).set({ enabled: false }).where(eq(schema.routeChannels.id, channel.id)).run();
    await rebuildTokenRoutesFromAvailability();
    expect(await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channel.id)).get()).toMatchObject({ enabled: false });
  });

  it.each([true, false])('来源暂时失效时保留群组配置，恢复后只补通道（启用=%s）', async (enabled) => {
    const site = await db.insert(schema.sites).values({
      name: 'source', url: 'http://127.0.0.1', platform: 'openai',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'mock-key',
    }).returning().get();
    await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'mimo-v2', available: true }).run();
    const source = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'mimo-v2', displayName: 'MiMo', displayIcon: 'Xiaomi', routingStrategy: 'round_robin', enabled,
    }).returning().get();
    const group = await db.insert(schema.tokenRoutes).values({
      routeMode: 'explicit_group', modelPattern: 'group', displayName: 'group',
    }).returning().get();
    const link = await db.insert(schema.routeGroupSources).values({
      groupRouteId: group.id, sourceRouteId: source.id,
    }).returning().get();
    const pattern = await db.insert(schema.tokenRoutes).values({ modelPattern: 'mimo-*' }).returning().get();
    const count = enabled ? 2 : 1;
    const stable = { createdRoutes: 0, removedRoutes: 0, createdChannels: 0, removedChannels: 0 };
    expect(await rebuildTokenRoutesFromAvailability()).toMatchObject({ ...stable, createdChannels: count });
    await db.update(schema.tokenRoutes).set({ decisionSnapshot: '{"selectedChannelId":1}' }).run();
    await db.update(schema.accounts).set({ status: 'expired' }).run();
    expect(await rebuildTokenRoutesFromAvailability()).toMatchObject({
      ...stable, models: 0, removedChannels: count, patternRouteRemovedChannels: count - 1,
    });
    expect(await rebuildTokenRoutesFromAvailability()).toMatchObject(stable);
    expect(await db.select().from(schema.routeChannels).all()).toEqual([]);
    expect(await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, source.id)).get()).toEqual(source);
    expect(await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, group.id)).get())
      .toMatchObject({ decisionSnapshot: null });
    expect(await db.select().from(schema.routeGroupSources).all()).toEqual([link]);

    await db.update(schema.accounts).set({ status: 'active' }).run();
    expect(await rebuildTokenRoutesFromAvailability()).toMatchObject({
      ...stable, createdChannels: count, patternRouteCreatedChannels: count - 1,
    });
    expect(await rebuildTokenRoutesFromAvailability()).toMatchObject(stable);
    expect((await db.select().from(schema.routeChannels).orderBy(schema.routeChannels.routeId).all()).map((row) => row.routeId))
      .toEqual(enabled ? [source.id, pattern.id] : [source.id]);
    expect(await db.select().from(schema.routeGroupSources).all()).toEqual([link]);
    await db.delete(schema.routeGroupSources).run();
    await db.update(schema.accounts).set({ status: 'expired' }).run();
    expect(await rebuildTokenRoutesFromAvailability()).toMatchObject({ ...stable, removedRoutes: 1, removedChannels: count });
  });

  it('removes stale pattern-group channels when automatic rebuild deletes exact routes', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-stale-pattern',
      url: 'https://site-stale-pattern.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-stale-pattern',
      accessToken: 'access-stale-pattern',
      status: 'active',
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-stale-pattern',
      source: 'manual',
      enabled: true,
      isDefault: true,
    }).returning().get();

    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id,
      modelName: 'gpt-5-current',
      available: true,
    }).run();

    const staleRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5-old',
      enabled: true,
    }).returning().get();
    const patternRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 're:^gpt-5.*$',
      displayName: 'gpt-5-group',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values([
      {
        routeId: staleRoute.id,
        accountId: account.id,
        tokenId: token.id,
        sourceModel: 'gpt-5-old',
        priority: 0,
        weight: 10,
        enabled: true,
        manualOverride: false,
      },
      {
        routeId: patternRoute.id,
        accountId: account.id,
        tokenId: token.id,
        sourceModel: 'gpt-5-old',
        priority: 0,
        weight: 10,
        enabled: true,
        manualOverride: false,
      },
    ]).run();

    const rebuild = await rebuildTokenRoutesFromAvailability();

    expect(rebuild.removedRoutes).toBe(1);
    expect(rebuild.patternRouteRemovedChannels).toBeGreaterThan(0);

    const patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRoute.id))
      .all();
    expect(patternChannels.map((channel) => channel.sourceModel)).toEqual(['gpt-5-current']);
  });

  it('adds matching pattern-group channels when automatic rebuild creates exact routes', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-new-pattern',
      url: 'https://site-new-pattern.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-new-pattern',
      accessToken: 'access-new-pattern',
      status: 'active',
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-new-pattern',
      source: 'manual',
      enabled: true,
      isDefault: true,
    }).returning().get();

    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id,
      modelName: 'gpt-5-new',
      available: true,
    }).run();

    const patternRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 're:^gpt-5.*$',
      displayName: 'gpt-5-group',
      enabled: true,
    }).returning().get();

    const rebuild = await rebuildTokenRoutesFromAvailability();

    expect(rebuild.createdRoutes).toBe(1);
    expect(rebuild.patternRouteCreatedChannels).toBe(1);

    const patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRoute.id))
      .all();
    expect(patternChannels).toHaveLength(1);
    expect(patternChannels[0]?.sourceModel).toBe('gpt-5-new');
    expect(patternChannels[0]?.manualOverride).toBe(false);
  });

  it('force-rebuilds pattern groups when a manual rebuild finds stable exact routes', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-manual-pattern-refresh',
      url: 'https://site-manual-pattern-refresh.example.com',
      platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'user-manual-pattern-refresh',
      accessToken: 'access-manual-pattern-refresh',
      status: 'active',
    }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-manual-pattern-refresh',
      source: 'manual',
      enabled: true,
      isDefault: true,
    }).returning().get();
    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id,
      modelName: 'gpt-5-stable',
      available: true,
    }).run();
    const patternRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 're:^gpt-5.*$',
      displayName: 'gpt-5-group',
      enabled: true,
    }).returning().get();

    await rebuildTokenRoutesFromAvailability();
    await db.delete(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRoute.id))
      .run();

    const rebuild = await rebuildTokenRoutesFromAvailability({ rebuildPatternRoutes: true });
    expect(rebuild.rebuiltPatternRoutes).toBe(1);
    const channels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRoute.id))
      .all();
    expect(channels.map((channel) => channel.sourceModel)).toEqual(['gpt-5-stable']);
  });
});
