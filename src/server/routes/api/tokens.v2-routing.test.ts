import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import type { RoutePreviewPayload } from '../../../shared/routingManagement.js';

type Database = typeof import('../../db/index.js');
describe('V2 routing persistence and preview', () => {
  let db: Database['db'];
  let schema: Database['schema'];
  let app: FastifyInstance;
  let router: typeof import('../../services/tokenRouter.js');
  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    router = await import('../../services/tokenRouter.js');
    app = await createRouteApp((await import('../../trpc/index.js')).registerAdminRpc);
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
      await app.inject({ method: 'POST', url: '/api/trpc/routes.create', payload: { modelPattern: 'model-a' } })
    ).json().result.data;
    await db
      .insert(schema.settings)
      .values({ key: 'default_route_preset', value: JSON.stringify('cost') })
      .run();
    const createdCost = (
      await app.inject({ method: 'POST', url: '/api/trpc/routes.create', payload: { modelPattern: 'model-b' } })
    ).json().result.data;
    const cost = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.id, createdCost.result.items[0].id)).get();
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
          .where(eq(schema.tokenRoutes.id, balanced.result.items[0].id))
          .get()
      ).routingConfig,
    ).toBeNull();
    const conflict = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: { modelPattern: 'bad', routingPreset: 'cost', routingStrategy: 'stable_first' },
    });
    expect(conflict.statusCode).toBe(400);
    const copied = (
      await app.inject({ method: 'POST', url: '/api/trpc/routes.copy', payload: JSON.stringify(cost.id), headers: { 'content-type': 'application/json' } })
    ).json().result.data;
    expect(
      (await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, copied.id)).get())
        .routingConfig,
    ).toBe(cost.routingConfig);
    await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.update',
      payload: { id: cost.id, routingStrategy: 'round_robin' },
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
      method: 'POST', url: '/api/trpc/routes.update',
      payload: { id: route.id, displayName: 'Renamed', routingStrategy: 'weighted', routingPreset: 'cost', expectedUpdatedAt: route.updatedAt },
    });
    expect(saved.statusCode).toBe(200);
    expect(saved.json().result.data.result.items).toMatchObject([{ id: route.id, write: 'updated' }]);
    for (const url of ['/api/trpc/routes.list', '/api/trpc/routes.summary']) {
      const read = await app.inject({ url });
      expect(read.json().result.data).toMatchObject([{ id: route.id, displayName: 'Renamed', routingConfig }]);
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
    await db.insert(schema.tokenModelAvailability).values(channels.map(channel => ({
      tokenId: channel.tokenId, modelName: 'actual-model', available: true,
    }))).run();
    await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.updateChannels',
      payload: {
        updates: channels.map((channel, index) => ({
          id: channel.id,
          priority: 0,
          sortOrder: 1 - index,
        })),
      },
    });
    const read = (
      await app.inject({ method: 'GET', url: '/api/trpc/routes.channels?input=' + route.id })
    ).json().result.data;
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
    const response = await app.inject({ method: 'POST', url: '/api/trpc/routes.preview', payload });
    expect(response.statusCode).toBe(200);
    expect(Object.values(response.json().result.data.counts)).toEqual([50, 50]);
    expect(await db.select().from(schema.routeChannels).all()).toEqual(before);
    expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(0);
    expect(router.__tokenRouterTestUtils.getStableFirstRotationCacheSize()).toBe(0);
  });

  it('serves only safe channel fields in the list and channel reads and preserves presets on ordinary edits', async () => {
    const { route, account, channels } = await seed();
    const saved = await app.inject({
      method: 'POST', url: '/api/trpc/routes.update', payload: { id: route.id, routingPreset: 'cost' },
    });
    expect(saved.statusCode, saved.body).toBe(200);
    const renamed = await app.inject({
      method: 'POST', url: '/api/trpc/routes.update', payload: { id: route.id, displayName: 'Renamed' },
    });
    expect(renamed.statusCode, renamed.body).toBe(200);

    const full = await app.inject({ url: '/api/trpc/routes.list' });
    const list = full.json().result.data[0];
    expect(renamed.json().result.data.updatedAt).toBe(list.updatedAt);
    const read = await app.inject({ url: '/api/trpc/routes.channels?input=' + route.id });
    expect(read.json().result.data).toEqual(list.channels);
    expect(list.channels.map((channel: { id: number }) => channel.id)).toEqual(channels.map(channel => channel.id));
    expect(list.channels[0].account.id).toBe(account.id);
    expect(list.displayName).toBe('Renamed');
    expect(JSON.parse(list.routingConfig).preset).toBe('cost');
    for (const response of [full, read]) {
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.body).not.toMatch(/accessToken|sk-one|session/);
    }
    const strategy = await app.inject({
      method: 'POST', url: '/api/trpc/routes.update', payload: { id: route.id, routingStrategy: 'round_robin' },
    });
    expect(strategy.statusCode, strategy.body).toBe(200);
    expect((await app.inject({ url: '/api/trpc/routes.summary' })).json().result.data[0]).toMatchObject({
      routingStrategy: 'round_robin', routingConfig: null,
    });
  });

  it('preserves disabled draft channels and individual ordering through create, update and batch reorder', async () => {
    const { account, token } = await seed();
    const route = await app.inject({ method: 'POST', url: '/api/trpc/routes.create', payload: { modelPattern: 'new-*' } });
    const routeId = route.json().result.data.result.items[0].id;
    const path = '/api/trpc/routes.channels?input=' + routeId;
    const created = await app.inject({
      method: 'POST', url: '/api/trpc/routes.createChannels',
      payload: { routeId, channels: [{ id: 1, accountId: account.id, tokenId: token.id, sourceModel: 'actual-model', priority: 2, sortOrder: 3, enabled: false }] },
    });
    expect(created.statusCode, created.body).toBe(200);
    expect((await app.inject({ url: path })).json().result.data).toMatchObject([{ enabled: false, priority: 2, sortOrder: 3 }]);
    const id = created.json().result.data.channels[1].id;
    const updated = await app.inject({ method: 'POST', url: '/api/trpc/routes.updateChannels', payload: { updates: [{ id: id, sortOrder: 4 }] } });
    expect(updated.statusCode, updated.body).toBe(200);
    expect(updated.json().result.data.result.items).toMatchObject([{ id, write: 'updated' }]);
    expect((await app.inject({ url: path })).json().result.data).toMatchObject([{ id, enabled: false, priority: 2, sortOrder: 4 }]);
    const batch = await app.inject({ method: 'POST', url: '/api/trpc/routes.updateChannels', payload: { updates: [{ id, priority: 1 }] } });
    expect(batch.json().result.data.result.items).toMatchObject([{ id, write: 'updated' }]);
    expect((await app.inject({ url: path })).json().result.data).toMatchObject([{ id, priority: 1, sortOrder: 4 }]);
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
    const id = channels[0].id;
    const update = async (enabled: boolean) => {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/routes.updateChannels', payload: { updates: [{ id, enabled }] } });
      expect(response.statusCode).toBe(200);
      const items = response.json().result.data.result.items;
      expect(items).toMatchObject([{ id }]);
      return items[0];
    };
    expect(['updated', 'unchanged']).toContain((await update(false)).write);
    expect(await update(true)).toMatchObject({ write: 'failed', reason: 'invalidChannelToken' });
    await db
      .update(schema.accountTokens)
      .set({ accountId: account.id, identityStatus: 'quarantined' })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    expect(await update(true)).toMatchObject({ write: 'failed', reason: 'invalidChannelToken' });
    await db
      .update(schema.accountTokens)
      .set({ identityStatus: 'active', accountIdentityRevision: 2 })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    expect(await update(true)).toMatchObject({ write: 'failed', reason: 'invalidChannelToken' });
    await db
      .update(schema.accountTokens)
      .set({ accountIdentityRevision: account.identityRevision })
      .where(eq(schema.accountTokens.id, token.id))
      .run();
    expect(await update(true)).toMatchObject({ write: 'updated' });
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
