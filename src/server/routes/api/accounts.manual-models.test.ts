import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('accounts manual models endpoint', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  }, 30_000);

  beforeEach(async () => {
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  afterAll(async () => {
  }, 30_000);

  it('adds manual models and sets isManual to true', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Test Site',
      url: 'https://test.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: 'test-token',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.addModels',
      payload: { id: account.id,
        models: ['gpt-4-manual', 'claude-3-manual'],
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data;
    expect(body.id).toBe(account.id);

    const models = await db.select().from(schema.modelAvailability).where(
      eq(schema.modelAvailability.accountId, account.id)
    ).all();

    expect(models).toHaveLength(2);
    expect(models.map(m => m.modelName).sort()).toEqual(['claude-3-manual', 'gpt-4-manual']);
    expect(models[0]?.isManual).toBe(true);
    expect(models[1]?.isManual).toBe(true);
  });

  it('updates existing synced models to manual if provided', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Test Site',
      url: 'https://test.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: 'test-token',
    }).returning().get();

    // Already-synced model that is NOT manual
    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-existing',
      available: true,
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.addModels',
      payload: { id: account.id,
        models: ['gpt-existing', 'gpt-new'],
      },
    });

    expect(response.statusCode).toBe(200);

    const models = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();

    expect(models).toHaveLength(2);
    const existing = models.find(m => m.modelName === 'gpt-existing');
    const newModel = models.find(m => m.modelName === 'gpt-new');

    expect(existing?.isManual).toBe(true); // Should be updated
    expect(newModel?.isManual).toBe(true);
  });

  it('fails if account does not exist', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.addModels',
      payload: { id: 999,
        models: ['gpt-4-manual'],
      },
    });

    expect(response.statusCode).toBe(404);
  });

  it('returns validation error for empty models array', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Test Site',
      url: 'https://test.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: 'test-token',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.addModels',
      payload: { id: account.id,
        models: [],
      },
    });

    expect(response.statusCode).toBe(400);
  });

  it('rejects non-string manual model entries at the route boundary', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Test Site',
      url: 'https://test.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: 'test-token',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.addModels',
      payload: { id: account.id,
        models: ['gpt-4-manual', 123],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('deletes only manual models for the target account', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Test Site',
      url: 'https://test.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: 'test-token',
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'manual-a',
        available: true,
        isManual: true,
      },
      {
        accountId: account.id,
        modelName: 'manual-b',
        available: true,
        isManual: true,
      },
      {
        accountId: account.id,
        modelName: 'synced-model',
        available: true,
        isManual: false,
      },
    ]);

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.removeModels',
      payload: { id: account.id,
        models: ['manual-a'],
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toEqual({ id: account.id });

    const models = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();

    expect(models.map((model) => `${model.modelName}:${model.isManual}`).sort()).toEqual([
      'manual-b:true',
      'synced-model:false',
    ]);
  });

  it('ignores duplicate and whitespace model names when deleting manual models', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Test Site',
      url: 'https://test.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      accessToken: 'test-token',
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: account.id,
        modelName: 'manual-a',
        available: true,
        isManual: true,
      },
      {
        accountId: account.id,
        modelName: 'manual-b',
        available: true,
        isManual: true,
      },
    ]);

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.removeModels',
      payload: { id: account.id,
        models: [' manual-a ', 'manual-a'],
      },
    });

    expect(response.statusCode).toBe(200);

    const models = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();

    expect(models.map((model) => model.modelName)).toEqual(['manual-b']);
  });
});
