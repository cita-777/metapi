import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

type DbModule = typeof import('../../db/index.js');
type TokenRouterModule = typeof import('../../services/tokenRouter.js');

describe('sites token-router cache invalidation', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let tokenRouter: TokenRouterModule['tokenRouter'];
  let invalidateTokenRouterCache: TokenRouterModule['invalidateTokenRouterCache'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');
    const tokenRouterModule = await import('../../services/tokenRouter.js');

    tokenRouter = tokenRouterModule.tokenRouter;
    invalidateTokenRouterCache = tokenRouterModule.invalidateTokenRouterCache;

    app = await createRouteApp(routesModule.adminHttpRoutes);
  });

  beforeEach(async () => {
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    withConfig({ tokenRouterCacheTtlMs: 60_000 });
    invalidateTokenRouterCache();
  });

  afterAll(async () => {
    invalidateTokenRouterCache();
  });

  it('recomputes probabilities with the new site weight after updating a site', async () => {
    const targetSite = await db.insert(schema.sites).values({
      name: 'weighted-target',
      url: 'https://weighted-target.example.com',
      platform: 'new-api',
      status: 'active',
      globalWeight: 1,
    }).returning().get();

    const competitorSite = await db.insert(schema.sites).values({
      name: 'weighted-competitor',
      url: 'https://weighted-competitor.example.com',
      platform: 'new-api',
      status: 'active',
      globalWeight: 1,
    }).returning().get();

    const targetAccount = await db.insert(schema.accounts).values({
      siteId: targetSite.id,
      username: 'target-user',
      accessToken: 'target-access-token',
      apiToken: 'sk-target-api-token',
      status: 'active',
      unitCost: 1,
      balance: 0,
    }).returning().get();

    const competitorAccount = await db.insert(schema.accounts).values({
      siteId: competitorSite.id,
      username: 'competitor-user',
      accessToken: 'competitor-access-token',
      apiToken: 'sk-competitor-api-token',
      status: 'active',
      unitCost: 1,
      balance: 0,
    }).returning().get();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      enabled: true,
    }).returning().get();

    await db.insert(schema.routeChannels).values([
      {
        routeId: route.id,
        accountId: targetAccount.id,
        tokenId: null,
        priority: 0,
        weight: 10,
        enabled: true,
      },
      {
        routeId: route.id,
        accountId: competitorAccount.id,
        tokenId: null,
        priority: 0,
        weight: 10,
        enabled: true,
      },
    ]).run();

    const before = await tokenRouter.explainSelection('gpt-4o-mini');
    const beforeTarget = before.candidates.find((candidate) => candidate.accountId === targetAccount.id);
    expect(beforeTarget?.probability).toBeCloseTo(50, 1);

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${targetSite.id}`,
      payload: { scope: 'ordinary',
        globalWeight: 100,
      },
    });

    expect(response.statusCode).toBe(200);

    const after = await tokenRouter.explainSelection('gpt-4o-mini');
    const afterTarget = after.candidates.find((candidate) => candidate.accountId === targetAccount.id);

    expect(afterTarget?.probability || 0).toBeGreaterThan(90);
    expect(afterTarget?.reason || '').toContain('站点权重=100.00');
  });
});
