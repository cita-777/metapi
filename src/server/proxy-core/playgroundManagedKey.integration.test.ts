import { getRequiredRow, migrateTestDb } from '../test-fixtures/tempDb.js';
import Fastify, { type FastifyInstance } from 'fastify';
import { eq } from 'drizzle-orm';
import { afterAll, assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

let app: FastifyInstance;
let upstream: FastifyInstance;
let database: typeof import('../db/index.js');
let runtime: typeof import('./logicalRequestLifecycle.js');
let router: typeof import('../services/tokenRouter.js');
let config: typeof import('../config.js')['config'];
let siteId: number;
let accountId: number;
let channelId: number;
let keyId: number;
const calls: Array<{ authorization?: string; model: string }> = [];

beforeAll(async () => {
  database = await migrateTestDb();
  ({ config } = await import('../config.js'));
  runtime = await import('./logicalRequestLifecycle.js');
  router = await import('../services/tokenRouter.js');
  const auth = await import('../middleware/auth.js');
  const { embeddingsProxyRoute } = await import('../routes/proxy/embeddings.js');
  const { registerAdminRpc } = await import('../trpc/index.js');

  upstream = Fastify();
  upstream.get('/api/pricing', async () => ({ data: [{ model_name: 'embed-real', quota_type: 0, model_ratio: 1, completion_ratio: 1 }], group_ratio: { default: 1 } }));
  upstream.post<{ Body: { model: string } }>('/v1/embeddings', async (request) => {
    calls.push({ authorization: request.headers.authorization, model: request.body.model });
    return { object: 'list', model: request.body.model, data: [{ object: 'embedding', index: 0, embedding: [0.1, 0.2] }], usage: { prompt_tokens: 100, total_tokens: 100 } };
  });
  const upstreamUrl = await upstream.listen({ port: 0, host: '127.0.0.1' });
  const { db, schema } = database;
  const site = await db.insert(schema.sites).values({ name: 'local upstream', url: upstreamUrl, platform: 'new-api' }).returning().get();
  siteId = site.id;
  const account = await db.insert(schema.accounts).values({ siteId, username: 'original', accessToken: '', apiToken: 'sk-upstream-owned', extraConfig: '{"credentialMode":"apikey"}' }).returning().get();
  accountId = account.id;
  const token = await db.insert(schema.accountTokens).values({ accountId, name: 'limited', token: 'sk-upstream-owned', modelAllowlist: '["embed-real"]', isDefault: true }).returning().get();
  await db.insert(schema.modelAvailability).values({ accountId, modelName: 'embed-real', available: true }).run();
  await db.insert(schema.tokenModelAvailability).values({ tokenId: token.id, modelName: 'embed-real', available: true }).run();
  const route = await db.insert(schema.tokenRoutes).values({ modelPattern: 'embed-alias', routingStrategy: 'stable_first', modelMapping: '{"embed-alias":"embed-real"}' }).returning().get();
  const channel = await db.insert(schema.routeChannels).values({ routeId: route.id, accountId, tokenId: token.id, sourceModel: 'embed-real' }).returning().get();
  channelId = channel.id;

  app = Fastify();
  await app.register(async (api) => {
    api.addHook('onRequest', auth.authMiddleware);
    await api.register(registerAdminRpc);
  });
  await app.register(async (proxy) => {
    proxy.addHook('onRequest', auth.proxyAuthMiddleware);
    runtime.registerLogicalRequestLifecycle(proxy, auth.getProxyAuthContext);
    await proxy.register(embeddingsProxyRoute);
  });
  config.authToken = 'local-playground-admin';
  config.proxyRequestTimeoutSec = 0;
  config.proxyFirstByteTimeoutSec = 0;
  config.proxyGlobalConcurrencyLimit = 1;
  config.notifyEnabled = false;
  const address = await app.listen({ port: 0, host: '127.0.0.1' });
  config.port = Number(new URL(address).port);
});

beforeEach(async () => {
  const { db, schema } = database;
  calls.length = 0;
  await db.delete(schema.proxyLogs).run();
  await db.delete(schema.downstreamApiKeys).run();
  await db.update(schema.routeChannels).set({ enabled: true, successCount: 0, failCount: 0, cooldownUntil: null, consecutiveFailCount: 0 }).where(eq(schema.routeChannels.id, channelId)).run();
  const key = await db.insert(schema.downstreamApiKeys).values({ name: 'test application', key: 'sk-downstream-owned', supportedModels: '["embed-alias"]', maxRequests: 1 }).returning().get();
  keyId = key.id;
  router.invalidateTokenRouterCache();
});

afterAll(async () => {
  await app?.close();
  await upstream?.close();
});

const envelope = () => ({ method: 'POST', path: '/v1/embeddings', requestKind: 'json', downstreamKeyId: keyId, jsonBody: { model: 'embed-alias', input: 'integration request' } });
const request = (payload: ReturnType<typeof envelope> & { forcedChannelId?: number } = envelope()) => app.inject({
  method: 'POST', url: '/api/trpc/playground.run', headers: { authorization: 'Bearer local-playground-admin' }, payload,
});

describe('操练场真实下游 Key 回环', () => {
  it('一格并发下只鉴权计数一次，以实际模型执行白名单并结算一次费用', async () => {
    const response = await request();
    expect(response.statusCode, response.body).toBe(200);
    expect(response.json().result.data.result).toMatchObject({ model: 'embed-real' });
    expect(calls).toEqual([{ authorization: 'Bearer sk-upstream-owned', model: 'embed-real' }]);
    await vi.waitFor(async () => {
      const key = await getRequiredRow(database.db.select().from(database.schema.downstreamApiKeys)
        .where(eq(database.schema.downstreamApiKeys.id, keyId)));
      const logs = await database.db.select().from(database.schema.proxyLogs).all();
      expect(logs).toHaveLength(1);
      expect(logs[0]).toMatchObject({ downstreamApiKeyId: keyId, accountId, accessTypeSnapshot: 'account', terminationReason: 'completed', modelRequested: 'embed-alias', modelActual: 'embed-real' });
      expect(key.usedRequests).toBe(1);
      expect(key.usedCost).toBeGreaterThan(0);
      assert(typeof logs[0].estimatedCost === 'number');
      expect(key.usedCost).toBeCloseTo(logs[0].estimatedCost, 8);
    });
    expect((await request()).statusCode).toBe(403);
    expect(calls).toHaveLength(1);
  });

  it('全局并发已满时内层返回429，只计一次请求且不产生上游日志', async () => {
    const occupied = runtime.createLogicalRequestLifecycle();
    try {
      const response = await request();
      expect(response.statusCode, response.body).toBe(429);
      expect(response.json().error.data).toMatchObject({ code: 'TOO_MANY_REQUESTS', reason: 'RATE_LIMITED' });
      expect(calls).toHaveLength(0);
      expect(await database.db.select().from(database.schema.proxyLogs).all()).toHaveLength(0);
      expect(await database.db.select().from(database.schema.downstreamApiKeys).where(eq(database.schema.downstreamApiKeys.id, keyId)).get()).toMatchObject({ usedRequests: 1, usedCost: 0 });
    } finally {
      occupied.release();
    }
  });

  it('拒绝停用密钥和混用固定通道，不使用管理员令牌绕过策略', async () => {
    await database.db.update(database.schema.downstreamApiKeys).set({ enabled: false }).where(eq(database.schema.downstreamApiKeys.id, keyId)).run();
    expect((await request()).statusCode).toBe(403);
    expect((await request({ ...envelope(), forcedChannelId: channelId })).statusCode).toBe(400);
    expect(calls).toHaveLength(0);
    expect(await database.db.select().from(database.schema.downstreamApiKeys).where(eq(database.schema.downstreamApiKeys.id, keyId)).get()).toMatchObject({ usedRequests: 0, usedCost: 0 });
  });
});
