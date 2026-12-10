import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import type { RoutePreviewPayload } from '../../contracts/routePreviewPayload.js';

type Database = typeof import('../../db/index.js');
describe('V2 routing persistence and preview', () => {
  let db: Database['db'];
  let schema: Database['schema'];
  let app: FastifyInstance;
  let router: typeof import('../../services/tokenRouter.js');
  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    router = await import('../../services/tokenRouter.js');
    app = await createRouteApp((await import('./tokens.js')).tokensRoutes);
  });
  beforeEach(async () => {
    await db.delete(schema.settings).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    router.invalidateTokenRouterCache();
    router.resetSiteRuntimeHealthState();
  });

  it('applies the current default only on creation, preserves clones and clears cost on strategy changes', async () => {
    const balanced = (
      await app.inject({ method: 'POST', url: '/api/routes', payload: { modelPattern: 'model-a' } })
    ).json();
    await db
      .insert(schema.settings)
      .values({ key: 'default_route_preset', value: JSON.stringify('cost') })
      .run();
    const cost = (
      await app.inject({ method: 'POST', url: '/api/routes', payload: { modelPattern: 'model-b' } })
    ).json();
    expect(cost.routingStrategy).toBe('weighted');
    expect(JSON.parse(cost.routingConfig).weights).toMatchObject({
      costWeight: 1,
      balanceWeight: 0,
      usageWeight: 0,
    });
    expect(
      (
        await db
          .select()
          .from(schema.tokenRoutes)
          .where(eq(schema.tokenRoutes.id, balanced.id))
          .get()
      ).routingConfig,
    ).toBeNull();
    const conflict = await app.inject({
      method: 'POST',
      url: '/api/routes',
      payload: { modelPattern: 'bad', routingPreset: 'cost', routingStrategy: 'stable_first' },
    });
    expect(conflict.statusCode).toBe(400);
    const copied = (
      await app.inject({ method: 'POST', url: `/api/routes/${cost.id}/copy` })
    ).json();
    expect(
      (await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, copied.id)).get())
        .routingConfig,
    ).toBe(cost.routingConfig);
    await app.inject({
      method: 'PUT',
      url: `/api/routes/${cost.id}`,
      payload: { routingStrategy: 'round_robin' },
    });
    expect(
      (await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, cost.id)).get())
        .routingConfig,
    ).toBeNull();
  });

  it('keeps the saved cost weights when the management editor resubmits the preset on rename', async () => {
    const routingConfig = JSON.stringify({
      version: 1, preset: 'cost',
      weights: { baseWeightFactor: 0.125, valueScoreFactor: 0.875, costWeight: 1, balanceWeight: 0, usageWeight: 0 },
    });
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'model-b', routingStrategy: 'weighted', routingConfig,
    }).returning().get();
    const saved = await app.inject({
      method: 'PUT', url: `/api/routes/${route.id}`,
      payload: { displayName: 'Renamed', routingStrategy: 'weighted', routingPreset: 'cost' },
    });
    expect(saved.statusCode).toBe(200);
    for (const url of ['/api/routes', '/api/routes?view=management']) {
      const read = await app.inject({ url });
      expect(read.json()).toMatchObject([{ id: route.id, displayName: 'Renamed', routingConfig }]);
    }
  });

  async function seed(model = 'actual-model') {
    const site = await db
      .insert(schema.sites)
      .values({ name: 'site', url: 'https://v2.invalid', platform: 'new-api' })
      .returning()
      .get();
    const account = await db
      .insert(schema.accounts)
      .values({ siteId: site.id, username: 'owner', accessToken: 'session', apiToken: 'sk-one' })
      .returning()
      .get();
    const token = await db
      .insert(schema.accountTokens)
      .values({
        accountId: account.id,
        name: 'one',
        token: 'sk-one',
        modelAllowlist: JSON.stringify([model]),
      })
      .returning()
      .get();
    const tokenTwo = await db
      .insert(schema.accountTokens)
      .values({ accountId: account.id, name: 'two', token: 'sk-two' })
      .returning()
      .get();
    const route = await db
      .insert(schema.tokenRoutes)
      .values({
        modelPattern: 'alias',
        modelMapping: JSON.stringify({ alias: 'actual-model' }),
        routingStrategy: 'round_robin',
      })
      .returning()
      .get();
    const channels = await db
      .insert(schema.routeChannels)
      .values([
        { routeId: route.id, accountId: account.id, tokenId: token.id, priority: 0 },
        { routeId: route.id, accountId: account.id, tokenId: tokenTwo.id, priority: 0 },
      ])
      .returning()
      .all();
    return { account, token, tokenTwo, route, channels };
  }

  it('persists same-priority ordering and previews isolated round-robin without changing live timestamps or logs', async () => {
    const { route, channels } = await seed();
    await app.inject({
      method: 'PUT',
      url: '/api/channels/batch',
      payload: {
        updates: channels.map((channel, index) => ({
          id: channel.id,
          priority: 0,
          sortOrder: 1 - index,
        })),
      },
    });
    const read = (
      await app.inject({ method: 'GET', url: `/api/routes/${route.id}/channels?view=management` })
    ).json();
    expect(read.map((channel: { id: number }) => channel.id)).toEqual(
      channels.map((channel) => channel.id).reverse(),
    );
    expect(JSON.stringify(read)).not.toContain('sk-one');
    const payload: RoutePreviewPayload = {
      model: 'alias',
      iterations: 100,
      seed: 17,
      route: {
        id: route.id,
        modelPattern: 'alias',
        modelMapping: route.modelMapping,
        routeMode: 'pattern',
        sourceRouteIds: [],
        enabled: true,
        routingStrategy: 'round_robin',
        channels: channels.map((channel) => ({
          id: channel.id,
          accountId: channel.accountId,
          tokenId: channel.tokenId,
          sourceModel: null,
          priority: 0,
          weight: 10,
          enabled: true,
        })),
      },
    };
    const before = await db.select().from(schema.routeChannels).all();
    const response = await app.inject({ method: 'POST', url: '/api/routes/preview', payload });
    expect(response.statusCode).toBe(200);
    expect(Object.values(response.json().counts)).toEqual([50, 50]);
    expect(await db.select().from(schema.routeChannels).all()).toEqual(before);
    expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(0);
    expect(router.__tokenRouterTestUtils.getStableFirstRotationCacheSize()).toBe(0);
  });

  it('serves the same channels in the legacy and management views and preserves presets on ordinary edits', async () => {
    const { route, account, channels } = await seed();
    const saved = await app.inject({
      method: 'PUT', url: `/api/routes/${route.id}`, payload: { routingPreset: 'cost' },
    });
    expect(saved.statusCode, saved.body).toBe(200);
    const renamed = await app.inject({
      method: 'PUT', url: `/api/routes/${route.id}`, payload: { displayName: 'Legacy edit' },
    });
    expect(renamed.statusCode, renamed.body).toBe(200);

    for (const path of ['/api/routes', `/api/routes/${route.id}/channels`]) {
      const legacy = await app.inject({ url: path });
      const management = await app.inject({ url: path + '?view=management' });
      expect(legacy.statusCode).toBe(200);
      expect(management.statusCode).toBe(200);
      const full = path === '/api/routes';
      const legacyChannels = full ? legacy.json()[0].channels : legacy.json();
      const managementChannels = full ? management.json()[0].channels : management.json();
      expect(legacyChannels[0]).toMatchObject({ account: { id: account.id, accessToken: 'session' } });
      expect(managementChannels.map((channel: { id: number }) => channel.id)).toEqual(channels.map((channel) => channel.id));
      expect(managementChannels[0].account).not.toHaveProperty('accessToken');
      expect(management.body).not.toContain('sk-one');
      if (full) {
        expect(management.json()[0].displayName).toBe('Legacy edit');
        expect(JSON.parse(management.json()[0].routingConfig).preset).toBe('cost');
      }
    }

    const strategy = await app.inject({
      method: 'PUT', url: `/api/routes/${route.id}`, payload: { routingStrategy: ' ROUND_ROBIN ' },
    });
    expect(strategy.statusCode, strategy.body).toBe(200);
    expect((await app.inject({ url: '/api/routes/summary' })).json()[0]).toMatchObject({
      routingStrategy: 'round_robin', routingConfig: null,
    });
  });

  it('preserves disabled draft channels and individual ordering through create, update and batch reorder', async () => {
    const { account, token } = await seed();
    const route = await app.inject({ method: 'POST', url: '/api/routes', payload: { modelPattern: 'new-*' } });
    const path = `/api/routes/${route.json().id}/channels`;
    const created = await app.inject({
      method: 'POST', url: path,
      payload: { accountId: account.id, tokenId: token.id, sourceModel: 'actual-model', priority: 2, sortOrder: 3, enabled: false },
    });
    expect(created.statusCode, created.body).toBe(200);
    expect(created.json()).toMatchObject({ enabled: false, priority: 2, sortOrder: 3 });
    const id = created.json().id;
    const updated = await app.inject({ method: 'PUT', url: `/api/channels/${id}`, payload: { sortOrder: 4 } });
    expect(updated.statusCode, updated.body).toBe(200);
    expect((await app.inject({ url: path })).json()).toMatchObject([{ id, enabled: false, priority: 2, sortOrder: 4 }]);
    const batch = await app.inject({ method: 'PUT', url: '/api/channels/batch', payload: { updates: [{ id, priority: 1 }] } });
    expect(batch.json()).toMatchObject({ success: true, channels: [{ id, priority: 1, sortOrder: 4 }] });
    expect((await app.inject({ url: path + '?view=management' })).json()).toMatchObject([{ id, sortOrder: 4 }]);
  });

  it('uses the mapped upstream model for policy and fails closed on fallback credentials or changed identities', async () => {
    const { route, account, token, channels } = await seed('alias');
    await db
      .update(schema.routeChannels)
      .set({ enabled: false })
      .where(eq(schema.routeChannels.id, channels[1].id))
      .run();
    expect(
      (await router.tokenRouter.explainSelection('alias')).candidates.find(
        (candidate) => candidate.channelId === channels[0].id,
      )?.eligible,
    ).toBe(false);
    expect(await router.tokenRouter.selectChannel('alias')).toBeNull();
    await db
      .update(schema.routeChannels)
      .set({ tokenId: null })
      .where(eq(schema.routeChannels.id, channels[0].id))
      .run();
    router.invalidateTokenRouterCache();
    expect(await router.tokenRouter.selectChannel('alias')).toBeNull();
    await db
      .update(schema.accountTokens)
      .set({ modelAllowlist: JSON.stringify(['actual-model']) })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    router.invalidateTokenRouterCache();
    expect((await router.tokenRouter.selectChannel('alias'))?.actualModel).toBe('actual-model');
    await db
      .update(schema.accounts)
      .set({ identityRevision: account.identityRevision + 1 })
      .where(eq(schema.accounts.id, account.id))
      .run();
    expect(await router.tokenRouter.selectChannel('alias')).toBeNull();
    expect(route.id).toBeGreaterThan(0);
  });

  it('rejects late success/failure writes from replaced account and token identities', async () => {
    const { account, token, channels } = await seed();
    const selected = await router.tokenRouter.selectPreferredChannel('alias', channels[0].id);
    expect(selected).not.toBeNull();
    if (!selected) throw new Error('fixture selection failed');
    await db
      .update(schema.accounts)
      .set({ identityRevision: 2 })
      .where(eq(schema.accounts.id, account.id))
      .run();
    await router.tokenRouter.recordSuccess(
      channels[0].id,
      100,
      1,
      'actual-model',
      account.id,
      selected.sourceSnapshot,
    );
    await router.tokenRouter.recordFailure(
      channels[0].id,
      { status: 500 },
      account.id,
      selected.sourceSnapshot,
    );
    expect(
      await db
        .select()
        .from(schema.routeChannels)
        .where(eq(schema.routeChannels.id, channels[0].id))
        .get(),
    ).toMatchObject({ successCount: 0, failCount: 0 });
    await db
      .update(schema.accounts)
      .set({ identityRevision: 1 })
      .where(eq(schema.accounts.id, account.id))
      .run();
    await db
      .update(schema.accountTokens)
      .set({ revision: 2 })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    await router.tokenRouter.recordSuccess(
      channels[0].id,
      100,
      1,
      'actual-model',
      account.id,
      selected.sourceSnapshot,
    );
    expect(
      await db
        .select()
        .from(schema.routeChannels)
        .where(eq(schema.routeChannels.id, channels[0].id))
        .get(),
    ).toMatchObject({ successCount: 0, failCount: 0 });
  });

  it('pins identities for all attempts of one logical request', async () => {
    const { account, token, tokenTwo, channels } = await seed();
    const { createLogicalRequestLifecycle, runWithLogicalRequest } =
      await import('../../proxy-core/logicalRequestLifecycle.js');
    const context = createLogicalRequestLifecycle();
    try {
      await runWithLogicalRequest(context, async () => {
        expect(
          await router.tokenRouter.selectPreferredChannel('alias', channels[0].id),
        ).not.toBeNull();
        await db
          .update(schema.accounts)
          .set({ identityRevision: 2 })
          .where(eq(schema.accounts.id, account.id))
          .run();
        for (const current of [token, tokenTwo])
          await db
            .update(schema.accountTokens)
            .set({ accountIdentityRevision: 2, revision: 2 })
            .where(eq(schema.accountTokens.id, current.id))
            .run();
        router.invalidateTokenRouterCache();
        expect(await router.tokenRouter.selectNextChannel('alias', [channels[0].id])).toBeNull();
      });
    } finally {
      context.release();
    }
  });

  it('preserves disabled historical bindings and refuses to reactivate mismatched or quarantined tokens', async () => {
    const { account, token, channels } = await seed();
    await db
      .insert(schema.tokenModelAvailability)
      .values({ tokenId: token.id, modelName: 'actual-model', available: true })
      .run();
    await db
      .update(schema.routeChannels)
      .set({ enabled: false })
      .where(eq(schema.routeChannels.id, channels[0].id))
      .run();
    const foreign = await db
      .insert(schema.accounts)
      .values({ siteId: account.siteId, accessToken: 'another' })
      .returning()
      .get();
    await db
      .update(schema.accountTokens)
      .set({ accountId: foreign.id })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    const update = (enabled: boolean) =>
      app.inject({ method: 'PUT', url: `/api/channels/${channels[0].id}`, payload: { enabled } });
    expect((await update(false)).statusCode).toBe(200);
    expect((await update(true)).statusCode).toBe(400);
    await db
      .update(schema.accountTokens)
      .set({ accountId: account.id, identityStatus: 'quarantined' })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    expect((await update(true)).statusCode).toBe(400);
    await db
      .update(schema.accountTokens)
      .set({ identityStatus: 'active', accountIdentityRevision: 2 })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    expect((await update(true)).statusCode).toBe(400);
    await db
      .update(schema.accountTokens)
      .set({ accountIdentityRevision: account.identityRevision })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    expect((await update(true)).statusCode).toBe(200);
    expect(
      await db
        .select()
        .from(schema.routeChannels)
        .where(eq(schema.routeChannels.id, channels[0].id))
        .get(),
    ).toMatchObject({ enabled: true, tokenId: token.id });
  });

  it('simulates stable site rotation in isolated state without touching live observations', async () => {
    const { route, channels } = await seed();
    const site = await db
      .insert(schema.sites)
      .values({ name: 'second', url: 'https://second.invalid', platform: 'new-api' })
      .returning()
      .get();
    const account = await db
      .insert(schema.accounts)
      .values({ siteId: site.id, apiToken: 'sk-second', accessToken: '' })
      .returning()
      .get();
    const channel = await db
      .insert(schema.routeChannels)
      .values({ routeId: route.id, accountId: account.id })
      .returning()
      .get();
    const selectedChannels = [channels[0], channel];
    const payload: RoutePreviewPayload = {
      model: 'alias',
      iterations: 100,
      seed: 42,
      route: {
        id: route.id,
        modelPattern: 'alias',
        modelMapping: route.modelMapping,
        enabled: true,
        routeMode: 'pattern',
        sourceRouteIds: [],
        routingStrategy: 'stable_first',
        channels: selectedChannels.map((row) => ({
          id: row.id,
          accountId: row.accountId,
          tokenId: row.tokenId,
          sourceModel: null,
          priority: 0,
          weight: 10,
          enabled: true,
        })),
      },
    };
    const before = await db.select().from(schema.routeChannels).all();
    const result = await router.tokenRouter.previewRouteDraft(payload);
    expect(Object.values(result.counts).sort()).toEqual([50, 50]);
    expect(await db.select().from(schema.routeChannels).all()).toEqual(before);
    expect(router.__tokenRouterTestUtils.getStableFirstRotationCacheSize()).toBe(0);
  });
});
