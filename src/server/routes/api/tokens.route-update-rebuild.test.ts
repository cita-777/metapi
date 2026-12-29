import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('routes.update route rebuild', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let resetTokenRouteReadLimitersForTests: (options?: { summaryPoints?: number; listPoints?: number }) => void;
  let seedId = 0;

  const nextId = () => {
    seedId += 1;
    return seedId;
  };

  const seedAccountWithToken = async (modelName: string) => {
    const id = nextId();
    const site = await db.insert(schema.sites).values({
      name: `site-${id}`,
      url: `https://example.com/${id}`,
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: `user-${id}`,
      accessToken: `access-${id}`,
      status: 'active',
    }).returning().get();

    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: `token-${id}`,
      token: `sk-token-${id}`,
      enabled: true,
      isDefault: true,
    }).returning().get();

    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id,
      modelName,
      available: true,
    }).run();

    return { site, account, token };
  };

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('../../trpc/index.js');
    resetTokenRouteReadLimitersForTests = (await import('../../trpc/routes.js')).resetTokenRouteReadLimitersForTests;

    app = await createRouteApp(routesModule.registerAdminRpc);
  });

  beforeEach(async () => {
    resetTokenRouteReadLimitersForTests();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.oauthRouteUnitMembers).run();
    await db.delete(schema.oauthRouteUnits).run();
    await db.delete(schema.settings).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    seedId = 0;
  });

  it('rebuilds only automatic channels when modelPattern changes', async () => {
    const oldCandidate = await seedAccountWithToken('claude-opus-4-5');
    const newCandidate = await seedAccountWithToken('gemini-2.0-flash');
    const manualCandidate = await seedAccountWithToken('manual-special');

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 're:^claude-.*$',
      displayName: 'old-group',
      enabled: true,
    }).returning().get();

    const autoChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: oldCandidate.account.id,
      tokenId: oldCandidate.token.id,
      sourceModel: 'claude-opus-4-5',
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    const manualChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: manualCandidate.account.id,
      tokenId: manualCandidate.token.id,
      sourceModel: 'manual-special',
      priority: 7,
      weight: 3,
      enabled: true,
      manualOverride: true,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.update',
      payload: { id: route.id,
        modelPattern: 're:^gemini-.*$',
        displayName: 'new-group',
      },
    });

    expect(response.statusCode).toBe(200);
    expect((await app.inject({ url: '/api/trpc/routes.list' })).json().result.data[0]).toMatchObject({
      id: route.id,
      modelPattern: 're:^gemini-.*$',
      displayName: 'new-group',
    });

    const routeChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, route.id))
      .all();

    expect(routeChannels.some((channel) => channel.id === manualChannel.id)).toBe(true);
    expect(routeChannels.some((channel) => channel.id === autoChannel.id)).toBe(false);

    const rebuiltAuto = routeChannels.find((channel) =>
      channel.accountId === newCandidate.account.id
      && channel.tokenId === newCandidate.token.id
      && channel.sourceModel === 'gemini-2.0-flash',
    );

    expect(rebuiltAuto).toBeDefined();
    expect(rebuiltAuto?.manualOverride).toBe(false);
    expect(rebuiltAuto?.priority).toBe(0);
    expect(rebuiltAuto?.weight).toBe(10);
  });

  it('rate limits repeated route overview reads', async () => {
    resetTokenRouteReadLimitersForTests({
      summaryPoints: 1,
      listPoints: 1,
    });

    const firstSummary = await app.inject({
      method: 'GET',
      url: '/api/trpc/routes.summary',
    });
    const secondSummary = await app.inject({
      method: 'GET',
      url: '/api/trpc/routes.summary',
    });
    const firstRoutes = await app.inject({
      method: 'GET',
      url: '/api/trpc/routes.list',
    });
    const secondRoutes = await app.inject({
      method: 'GET',
      url: '/api/trpc/routes.list',
    });

    expect(firstSummary.statusCode).toBe(200);
    expect(secondSummary.statusCode).toBe(429);
    expect(firstRoutes.statusCode).toBe(200);
    expect(secondRoutes.statusCode).toBe(429);
  });

  it('creates explicit-group routes with sourceRouteIds and aggregates source channels', async () => {
    const sourceA = await seedAccountWithToken('claude-opus-4-5');
    const sourceB = await seedAccountWithToken('claude-sonnet-4-5');

    const exactRouteA = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-5',
      enabled: true,
    }).returning().get();
    const exactRouteB = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-sonnet-4-5',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values([
      {
        routeId: exactRouteA.id,
        accountId: sourceA.account.id,
        tokenId: sourceA.token.id,
        sourceModel: 'claude-opus-4-5',
        priority: 0,
        weight: 10,
        successCount: 12,
        failCount: 3,
        enabled: true,
        manualOverride: false,
      },
      {
        routeId: exactRouteB.id,
        accountId: sourceB.account.id,
        tokenId: sourceB.token.id,
        sourceModel: 'claude-sonnet-4-5',
        priority: 1,
        weight: 8,
        successCount: 7,
        failCount: 2,
        enabled: true,
        manualOverride: false,
      },
    ]).run();

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 'claude-opus-4-6',
        sourceRouteIds: [exactRouteA.id, exactRouteB.id],
        routingStrategy: 'weighted',
      },
    });

    expect(createResponse.statusCode).toBe(200);
    expect((await app.inject({ url: '/api/trpc/routes.list' })).json().result.data.find((item: { id: number }) => item.id === createResponse.json().result.data.result.items[0].id)).toMatchObject({
      displayName: 'claude-opus-4-6',
      routeMode: 'explicit_group',
      sourceRouteIds: [exactRouteA.id, exactRouteB.id],
    });

    const createdRouteId = createResponse.json().result.data.result.items[0].id;

    const storedChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, createdRouteId))
      .all();
    expect(storedChannels).toHaveLength(0);

    const summaryResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/routes.summary',
    });
    expect(summaryResponse.statusCode).toBe(200);
    expect(summaryResponse.json().result.data).toContainEqual(expect.objectContaining({
      id: createdRouteId,
      routeMode: 'explicit_group',
      sourceRouteIds: [exactRouteA.id, exactRouteB.id],
      channelCount: 2,
      enabledChannelCount: 2,
      requestCount: 24,
      siteNames: expect.arrayContaining([sourceA.site.name, sourceB.site.name]),
    }));
    expect(summaryResponse.json().result.data).toContainEqual(expect.objectContaining({ id: exactRouteA.id, requestCount: 15 }));
    expect(summaryResponse.json().result.data).toContainEqual(expect.objectContaining({ id: exactRouteB.id, requestCount: 9 }));

    const channelsResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/routes.channels?input=' + createdRouteId,
    });
    expect(channelsResponse.statusCode).toBe(200);
    expect(channelsResponse.json().result.data).toEqual(expect.arrayContaining([
      expect.objectContaining({
        routeId: exactRouteA.id,
        accountId: sourceA.account.id,
        sourceModel: 'claude-opus-4-5',
      }),
      expect.objectContaining({
        routeId: exactRouteB.id,
        accountId: sourceB.account.id,
        sourceModel: 'claude-sonnet-4-5',
      }),
    ]));

    // 列表同时加载停用来源自己的通道，合并路由仍应与单独读取和实际选路一致。
    for (const enabled of [false, true]) {
      const toggle = await app.inject({
        method: 'POST', url: '/api/trpc/routes.setEnabled', payload: { ids: [exactRouteA.id], enabled },
      });
      expect(toggle.json().result.data.result.items).toMatchObject([{ id: exactRouteA.id, write: 'updated' }]);
      const channels = (await app.inject({ url: '/api/trpc/routes.channels?input=' + createdRouteId })).json().result.data;
      expect(channels).toHaveLength(enabled ? 2 : 1);
      const decisions = await app.inject({
        method: 'POST', url: '/api/trpc/routes.decisions', payload: { routeIds: [createdRouteId] },
      });
      expect(decisions.json().result.data.decisions[createdRouteId].candidates).toHaveLength(channels.length);
      const list = (await app.inject({ url: '/api/trpc/routes.list' })).json().result.data;
      expect(list).toContainEqual(expect.objectContaining({
        id: exactRouteA.id, enabled, channels: [expect.objectContaining({ accountId: sourceA.account.id })],
      }));
      expect(list).toContainEqual(expect.objectContaining({
        id: createdRouteId, sourceRouteIds: [exactRouteA.id, exactRouteB.id], channels,
      }));
      const summary = (await app.inject({ url: '/api/trpc/routes.summary' })).json().result.data;
      expect(summary).toContainEqual(expect.objectContaining({
        id: createdRouteId, channelCount: channels.length, enabledChannelCount: channels.length, requestCount: enabled ? 24 : 9,
      }));
    }
  });

  it('syncs explicit-group routing strategy to unique source routes', async () => {
    await seedAccountWithToken('claude-opus-4-5');
    await seedAccountWithToken('claude-sonnet-4-5');

    const exactRouteA = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-5',
      enabled: true,
      routingStrategy: 'weighted',
    }).returning().get();
    const exactRouteB = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-sonnet-4-5',
      enabled: true,
      routingStrategy: 'weighted',
    }).returning().get();

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 'claude-opus-4-6',
        sourceRouteIds: [exactRouteA.id, exactRouteB.id],
        routingStrategy: 'stable_first',
      },
    });

    expect(createResponse.statusCode).toBe(200);

    const refreshedRouteA = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.id, exactRouteA.id))
      .get();
    const refreshedRouteB = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.id, exactRouteB.id))
      .get();

    expect(refreshedRouteA?.routingStrategy).toBe('stable_first');
    expect(refreshedRouteB?.routingStrategy).toBe('stable_first');

    const groupRouteId = createResponse.json().result.data.result.items[0].id;
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.update',
      payload: { id: groupRouteId,
        routingStrategy: 'round_robin',
      },
    });

    expect(updateResponse.statusCode).toBe(200);

    const updatedRouteA = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.id, exactRouteA.id))
      .get();
    const updatedRouteB = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.id, exactRouteB.id))
      .get();

    expect(updatedRouteA?.routingStrategy).toBe('round_robin');
    expect(updatedRouteB?.routingStrategy).toBe('round_robin');
  });

  it('does not overwrite source routes shared by another explicit-group', async () => {
    await seedAccountWithToken('claude-opus-4-5');

    const sharedSourceRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-5',
      enabled: true,
      routingStrategy: 'weighted',
    }).returning().get();

    const firstGroupResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 'claude-opus-4-6',
        sourceRouteIds: [sharedSourceRoute.id],
        routingStrategy: 'stable_first',
      },
    });
    expect(firstGroupResponse.statusCode).toBe(200);

    await db.update(schema.tokenRoutes).set({
      routingStrategy: 'weighted',
    }).where(eq(schema.tokenRoutes.id, sharedSourceRoute.id)).run();

    const secondGroupResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 'claude-opus-4-6-alt',
        sourceRouteIds: [sharedSourceRoute.id],
        routingStrategy: 'round_robin',
      },
    });
    expect(secondGroupResponse.statusCode).toBe(200);

    const refreshedSharedRoute = await db.select().from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.id, sharedSourceRoute.id))
      .get();

    expect(refreshedSharedRoute?.routingStrategy).toBe('weighted');
  });

  it('fills missing sourceModel from source exact routes when loading explicit-group channels', async () => {
    const sourceA = await seedAccountWithToken('deepseek-chat');
    const sourceB = await seedAccountWithToken('deepseek-reasoner');

    const exactRouteA = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'deepseek-chat',
      enabled: true,
    }).returning().get();
    const exactRouteB = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'deepseek-reasoner',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values([
      {
        routeId: exactRouteA.id,
        accountId: sourceA.account.id,
        tokenId: sourceA.token.id,
        sourceModel: null,
        priority: 0,
        weight: 10,
        enabled: true,
        manualOverride: false,
      },
      {
        routeId: exactRouteB.id,
        accountId: sourceB.account.id,
        tokenId: sourceB.token.id,
        sourceModel: null,
        priority: 1,
        weight: 8,
        enabled: true,
        manualOverride: false,
      },
    ]).run();

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 'deepseekv1',
        sourceRouteIds: [exactRouteA.id, exactRouteB.id],
      },
    });

    expect(createResponse.statusCode).toBe(200);
    const createdRouteId = createResponse.json().result.data.result.items[0].id;

    const channelsResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/routes.channels?input=' + createdRouteId,
    });

    expect(channelsResponse.statusCode).toBe(200);
    expect(channelsResponse.json().result.data).toEqual(expect.arrayContaining([
      expect.objectContaining({
        routeId: exactRouteA.id,
        accountId: sourceA.account.id,
        sourceModel: 'deepseek-chat',
      }),
      expect.objectContaining({
        routeId: exactRouteB.id,
        accountId: sourceB.account.id,
        sourceModel: 'deepseek-reasoner',
      }),
    ]));
  });

  it('rejects invalid explicit-group payloads', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: '',
        sourceRouteIds: [],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
  });

  it('rejects non-string displayName when creating explicit-group routes', async () => {
    const sourceRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-5',
      enabled: true,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 123,
        sourceRouteIds: [sourceRoute.id],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
  });

  it('rejects non-number sourceRouteIds when creating explicit-group routes', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 'claude-opus-4-6',
        sourceRouteIds: ['1'],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
  });

  it('rejects non-boolean enabled when updating routes', async () => {
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o',
      enabled: true,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.update',
      payload: { id: route.id,
        enabled: 'false',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
  });

  it('rejects non-number accountId when adding route channels', async () => {
    const seeded = await seedAccountWithToken('gpt-4o-mini');
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.createChannels',
      payload: { routeId: route.id, channels: [{ id: 1,
        accountId: String(seeded.account.id),
        tokenId: seeded.token.id,
      }] },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
  });

  it('rejects non-boolean enabled when updating channels', async () => {
    const seeded = await seedAccountWithToken('gpt-4o-mini');
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: seeded.account.id,
      tokenId: seeded.token.id,
      sourceModel: 'gpt-4o-mini',
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.updateChannels',
      payload: { updates: [{ id: channel.id,
        enabled: 'false',
      }] },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
  });

  it('rejects non-number accountId when batch-adding route channels', async () => {
    const seeded = await seedAccountWithToken('gpt-4o-mini');
    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.createChannels',
      payload: {
        routeId: route.id,
        channels: [
          {
            id: 1,
            accountId: String(seeded.account.id),
            tokenId: seeded.token.id,
          },
        ],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
  });

  it('accepts null tokenId when updating a channel and falls back to the account default token', async () => {
    const seeded = await seedAccountWithToken('gpt-4o-mini');
    const alternateToken = await db.insert(schema.accountTokens).values({
      accountId: seeded.account.id,
      name: 'token-alt',
      token: 'sk-token-alt',
      enabled: true,
      isDefault: false,
    }).returning().get();
    await db.insert(schema.tokenModelAvailability).values({
      tokenId: alternateToken.id,
      modelName: 'gpt-4o-mini',
      available: true,
    }).run();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();
    const channel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: seeded.account.id,
      tokenId: alternateToken.id,
      sourceModel: 'gpt-4o-mini',
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: true,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.updateChannels',
      payload: { updates: [{ id: channel.id,
        tokenId: null,
      }] },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data.result.items).toMatchObject([{ id: channel.id, write: 'updated' }]);

    const updated = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channel.id)).get();
    expect(updated?.tokenId).toBe(seeded.token.id);
  });

  it('syncs pattern-group channels when exact source route channels change or get disabled', async () => {
    const sourceA = await seedAccountWithToken('gpt-5-alpha');
    const sourceB = await seedAccountWithToken('gpt-5-mini');
    const manualSource = await seedAccountWithToken('manual-special');

    const exactRouteA = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5-alpha',
      enabled: true,
    }).returning().get();
    const exactRouteB = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5-mini',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values({
      routeId: exactRouteA.id,
      accountId: sourceA.account.id,
      tokenId: sourceA.token.id,
      sourceModel: 'gpt-5-alpha',
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).run();
    const sourceBChannel = await db.insert(schema.routeChannels).values({
      routeId: exactRouteB.id,
      accountId: sourceB.account.id,
      tokenId: sourceB.token.id,
      sourceModel: 'gpt-5-mini',
      priority: 3,
      weight: 7,
      enabled: true,
      manualOverride: true,
    }).returning().get();

    const patternResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        modelPattern: 're:^gpt-5.*$',
        displayName: 'gpt-5-group',
      },
    });
    expect(patternResponse.statusCode).toBe(200);
    const patternRouteId = patternResponse.json().result.data.result.items[0].id as number;

    const initialPatternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    const copiedB = initialPatternChannels.find((channel) => channel.sourceModel === 'gpt-5-mini');
    expect(initialPatternChannels.map((channel) => channel.sourceModel).sort()).toEqual(['gpt-5-alpha', 'gpt-5-mini']);
    expect(copiedB?.priority).toBe(3);
    expect(copiedB?.weight).toBe(7);
    expect(copiedB?.manualOverride).toBe(false);

    const manualPatternChannel = await db.insert(schema.routeChannels).values({
      routeId: patternRouteId,
      accountId: manualSource.account.id,
      tokenId: manualSource.token.id,
      sourceModel: 'manual-special',
      priority: 9,
      weight: 1,
      enabled: true,
      manualOverride: true,
    }).returning().get();

    const deleteResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.removeChannel', payload: { id: sourceBChannel.id },
    });
    expect(deleteResponse.statusCode).toBe(200);

    let patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    expect(patternChannels.map((channel) => channel.sourceModel).sort()).toEqual(['gpt-5-alpha', 'manual-special']);
    expect(patternChannels.some((channel) => channel.id === manualPatternChannel.id)).toBe(true);

    const addResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.createChannels',
      payload: { routeId: exactRouteB.id, channels: [{ id: 1,
        accountId: sourceB.account.id,
        tokenId: sourceB.token.id,
        sourceModel: 'gpt-5-mini',
      }] },
    });
    expect(addResponse.statusCode).toBe(200);
    const readdedSourceBChannelId = addResponse.json().result.data.channels[1].id as number;

    patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    expect(patternChannels.map((channel) => channel.sourceModel).sort()).toEqual(['gpt-5-alpha', 'gpt-5-mini', 'manual-special']);

    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.updateChannels',
      payload: { updates: [{ id: readdedSourceBChannelId,
        priority: 6,
        weight: 4,
      }] },
    });
    expect(updateResponse.statusCode).toBe(200);

    patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    const updatedPatternB = patternChannels.find((channel) => channel.sourceModel === 'gpt-5-mini');
    expect(updatedPatternB?.priority).toBe(6);
    expect(updatedPatternB?.weight).toBe(4);
    expect(updatedPatternB?.manualOverride).toBe(false);

    const disableResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.setEnabled',
      payload: {
        ids: [exactRouteB.id],
        enabled: false,
      },
    });
    expect(disableResponse.statusCode).toBe(200);

    patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    expect(patternChannels.map((channel) => channel.sourceModel).sort()).toEqual(['gpt-5-alpha', 'manual-special']);
    expect(patternChannels.some((channel) => channel.id === manualPatternChannel.id)).toBe(true);
  });

  it('preserves OAuth route-unit channels when rebuilding pattern groups from exact routes', async () => {
    const sourceA = await seedAccountWithToken('gpt-5-route-unit');
    const sourceB = await seedAccountWithToken('gpt-5-route-unit');

    const routeUnit = await db.insert(schema.oauthRouteUnits).values({
      siteId: sourceA.site.id,
      provider: 'codex',
      name: 'Codex Route Unit',
      strategy: 'round_robin',
      enabled: true,
    }).returning().get();
    await db.insert(schema.oauthRouteUnitMembers).values([
      { unitId: routeUnit.id, accountId: sourceA.account.id, sortOrder: 0 },
      { unitId: routeUnit.id, accountId: sourceB.account.id, sortOrder: 1 },
    ]).run();

    const exactRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5-route-unit',
      enabled: true,
    }).returning().get();
    const exactChannel = await db.insert(schema.routeChannels).values({
      routeId: exactRoute.id,
      accountId: sourceA.account.id,
      tokenId: null,
      oauthRouteUnitId: routeUnit.id,
      sourceModel: 'gpt-5-route-unit',
      priority: 4,
      weight: 6,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    const patternResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        modelPattern: 're:^gpt-5-route.*$',
        displayName: 'gpt-route-unit-group',
      },
    });
    expect(patternResponse.statusCode).toBe(200);
    const patternRouteId = patternResponse.json().result.data.result.items[0].id as number;

    let patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    expect(patternChannels).toHaveLength(1);
    expect(patternChannels[0]).toMatchObject({
      accountId: sourceA.account.id,
      tokenId: null,
      oauthRouteUnitId: routeUnit.id,
      sourceModel: 'gpt-5-route-unit',
      priority: 4,
      weight: 6,
      manualOverride: false,
    });

    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.updateChannels',
      payload: { updates: [{ id: exactChannel.id,
        priority: 7,
      }] },
    });
    expect(updateResponse.statusCode).toBe(200);

    patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    expect(patternChannels).toHaveLength(1);
    expect(patternChannels[0]).toMatchObject({
      oauthRouteUnitId: routeUnit.id,
      priority: 7,
      manualOverride: false,
    });
  });

  it('removes exact source channels from pattern groups when deleting an exact route', async () => {
    const source = await seedAccountWithToken('gpt-5-delete-me');
    const exactRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5-delete-me',
      enabled: true,
    }).returning().get();
    await db.insert(schema.routeChannels).values({
      routeId: exactRoute.id,
      accountId: source.account.id,
      tokenId: source.token.id,
      sourceModel: 'gpt-5-delete-me',
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).run();

    const patternResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        modelPattern: 're:^gpt-5.*$',
        displayName: 'gpt-5-group',
      },
    });
    expect(patternResponse.statusCode).toBe(200);
    const patternRouteId = patternResponse.json().result.data.result.items[0].id as number;

    let patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    expect(patternChannels.map((channel) => channel.sourceModel)).toEqual(['gpt-5-delete-me']);

    const deleteResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.remove', payload: { id: exactRoute.id },
    });
    expect(deleteResponse.statusCode).toBe(200);

    patternChannels = await db.select().from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, patternRouteId))
      .all();
    expect(patternChannels).toHaveLength(0);
  });

  it('prefers an explicit-group display name over a colliding exact route', async () => {
    const exactCandidate = await seedAccountWithToken('claude-opus-4-6');
    const groupedCandidate = await seedAccountWithToken('claude-opus-4-5');

    const exactRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-6',
      enabled: true,
    }).returning().get();
    const sourceRoute = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'claude-opus-4-5',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values([
      {
        routeId: exactRoute.id,
        accountId: exactCandidate.account.id,
        tokenId: exactCandidate.token.id,
        sourceModel: 'claude-opus-4-6',
        priority: 0,
        weight: 10,
        enabled: true,
        manualOverride: false,
      },
      {
        routeId: sourceRoute.id,
        accountId: groupedCandidate.account.id,
        tokenId: groupedCandidate.token.id,
        sourceModel: 'claude-opus-4-5',
        priority: 0,
        weight: 10,
        enabled: true,
        manualOverride: false,
      },
    ]).run();

    const groupResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.create',
      payload: {
        routeMode: 'explicit_group',
        displayName: 'claude-opus-4-6',
        sourceRouteIds: [sourceRoute.id],
      },
    });

    expect(groupResponse.statusCode).toBe(200);

    const decisionResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/routes.modelDecisions',
      payload: { models: ['claude-opus-4-6'] },
    });

    expect(decisionResponse.statusCode).toBe(200);
    expect(decisionResponse.json().result.data.decisions).toMatchObject({
      'claude-opus-4-6': {
        matched: true,
        routeId: groupResponse.json().result.data.result.items[0].id,
        actualModel: 'claude-opus-4-5',
      },
    });
  });
});
