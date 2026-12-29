import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { and, eq } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('/api/trpc/catalog.models?input=%7B%7D', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    vi.resetModules();
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('../../trpc/index.js');

    app = await createRouteApp(routesModule.registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('returns account-level discovered models even when account has no managed tokens', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'site-no-token',
      url: 'https://site-no-token.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'alice',
      accessToken: 'session-token',
      status: 'active',
      balance: 12.5,
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'claude-sonnet-4-5-20250929',
      available: true,
      latencyMs: 233,
    }).run();

    const visibleRows = await db.select().from(schema.modelAvailability)
      .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(
        and(
          eq(schema.modelAvailability.available, true),
          eq(schema.accounts.status, 'active'),
          eq(schema.sites.status, 'active'),
        ),
      )
      .all();
    expect(visibleRows).toHaveLength(1);

    const response = await app.inject({
      method: 'GET',
      url: '/api/trpc/catalog.models?input=%7B%7D',
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as {
      models: Array<{
        name: string;
        accountCount: number;
        tokenCount: number;
        accounts: Array<{
          id: number;
          site: string;
          username: string | null;
          tokens: Array<{ id: number; name: string; isDefault: boolean }>;
        }>;
      }>;
    };
    const model = body.models.find((item) => item.name === 'claude-sonnet-4-5-20250929');
    expect(model).toBeDefined();
    expect(model?.accountCount).toBe(1);
    expect(model?.tokenCount).toBe(0);
    expect(model?.accounts).toHaveLength(1);
    expect(model?.accounts[0]).toMatchObject({
      id: account.id,
      site: 'site-no-token',
      username: 'alice',
      tokens: [],
    });
  });

  it('模型详情保留成功通道的协议证据，参数错误不计为不支持', async () => {
    const { recordUpstreamEndpointFailure, recordUpstreamEndpointSuccess, resetUpstreamEndpointRuntimeState } =
      await import('../../services/upstreamEndpointRuntimeMemory.js');
    const { invalidateTokenRouterCache } = await import('../../services/tokenRouter.js');
    const modelName = 'catalog-text';
    const site = await db.insert(schema.sites).values({
      name: 'gateway', url: 'https://gateway.example', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'synthetic', extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();
    await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName, available: true }).run();
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: modelName }).returning().get();
    await db.insert(schema.routeChannels).values({ routeId: route.id, accountId: account.id }).run();
    invalidateTokenRouterCache();
    const context = {
      siteId: site.id, accountId: account.id, identityRevision: account.identityRevision, modelName,
      downstreamFormat: 'responses', endpoint: 'responses', requestPath: '/v1/responses',
    } as const;
    const address = await app.listen({ host: '127.0.0.1', port: 0 });
    const counts = async () => {
      const response = await fetch(address + '/api/trpc/catalog.models?input=%7B%7D');
      expect(response.status).toBe(200);
      const body = (await response.json()).result.data as { models: { protocolCounts: { responses: unknown } }[] };
      return body.models[0].protocolCounts.responses;
    };
    try {
      recordUpstreamEndpointSuccess(context);
      recordUpstreamEndpointFailure({
        ...context, status: 400, errorText: '{"error":{"type":"invalid_request_error","message":"Invalid tool schema"}}',
      });
      expect(await counts()).toEqual({ supported: 1, unknown: 0, unsupported: 0 });
      recordUpstreamEndpointFailure({ ...context, status: 404, errorText: 'Unknown endpoint /v1/responses' });
      expect(await counts()).toEqual({ supported: 0, unknown: 0, unsupported: 1 });
    } finally {
      resetUpstreamEndpointRuntimeState();
      invalidateTokenRouterCache();
    }
  });

  it('keeps disabled known models and computes route associations with server pattern semantics', async () => {
    const site = await db.insert(schema.sites).values({ name: 'known', url: 'https://known.example', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, username: 'disabled', accessToken: '', apiToken: 'secret', status: 'disabled', extraConfig: JSON.stringify({ credentialMode: 'apikey' }) }).returning().get();
    await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'gpt-known', available: true, isManual: true }).run();
    const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'gpt-*', enabled: true }).returning().get();
    const response = await app.inject({ method: 'GET', url: '/api/trpc/catalog.models?input=%7B%7D' });
    expect(response.statusCode).toBe(200);
    const model = response.json().result.data.models[0];
    expect(model).toMatchObject({ name: 'gpt-known', availability: 'disabled', sources: ['manual'], routeIds: [route.id], contextLength: null, pricingSources: [] });
    expect(model.protocolCounts.responses).toEqual({ supported: 0, unknown: 0, unsupported: 0 });
    expect(model.accounts[0]).toMatchObject({ id: account.id, status: 'disabled', siteId: site.id, credentialMode: 'apikey' });
    expect(JSON.stringify(response.json().result.data)).not.toContain('secret');
  });

  it('shows denied tokens as unavailable and never bypasses an exact model policy via account discovery', async () => {
    const site = await db.insert(schema.sites).values({ name: 'policy', url: 'https://policy.example', platform: 'new-api' }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'session', status: 'active', extraConfig: JSON.stringify({ credentialMode: 'session' }) }).returning().get();
    const token = await db.insert(schema.accountTokens).values({ accountId: account.id, name: 'restricted', token: 'sk-private', modelAllowlist: JSON.stringify(['gpt-permitted']) }).returning().get();
    await db.insert(schema.tokenModelAvailability).values({ tokenId: token.id, modelName: 'gpt-denied', available: true }).run();
    await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'gpt-denied', available: true }).run();
    const response = await app.inject({ method: 'GET', url: '/api/trpc/catalog.models?input=%7B%7D' });
    expect(response.json().result.data.models[0]).toMatchObject({ availability: 'unavailable', accounts: [{ available: false, tokens: [{ id: token.id, available: false }] }] });
  });
});
