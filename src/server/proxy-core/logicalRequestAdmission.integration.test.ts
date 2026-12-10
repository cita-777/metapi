import { migrateTestDb } from '../test-fixtures/tempDb.js';
import Fastify, { type FastifyInstance } from 'fastify';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

type DbModule = typeof import('../db/index.js');

describe('真实鉴权与全局admission的请求计数', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let runtime: typeof import('./logicalRequestLifecycle.js');
  let config: typeof import('../config.js')['config'];
  let keys: typeof import('../services/downstreamApiKeyService.js');

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    ({ config } = await import('../config.js'));
    runtime = await import('./logicalRequestLifecycle.js');
    keys = await import('../services/downstreamApiKeyService.js');
    const { proxyAuthMiddleware, getProxyAuthContext } = await import('../middleware/auth.js');
    app = Fastify();
    app.addHook('onRequest', proxyAuthMiddleware);
    runtime.registerLogicalRequestLifecycle(app, getProxyAuthContext);
    app.post('/v1/responses', async () => ({ completed: true }));
  });
  beforeEach(async () => {
    config.proxyGlobalConcurrencyLimit = 1;
    config.proxyRequestTimeoutSec = 0;
    await db.delete(schema.downstreamApiKeys).run();
    await db.delete(schema.proxyLogs).run();
  });
  afterAll(async () => {
    await app?.close();
  });

  it('鉴权成功后busy仍消费请求预算一次，费用为0且不生成上游日志', async () => {
    const key = await db.insert(schema.downstreamApiKeys).values({ name: 'busy', key: 'sk-v2-busy', maxRequests: 2 }).returning().get();
    const occupied = runtime.createLogicalRequestLifecycle();
    try {
      const busy = await app.inject({ method: 'POST', url: '/v1/responses', headers: { authorization: `Bearer ${key.key}` } });
      expect(busy.statusCode).toBe(429);
      expect(busy.json()).toMatchObject({ error: { code: 'rejected' } });
      const saved = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, key.id)).get();
      expect(saved).toMatchObject({ usedRequests: 1, usedCost: 0 });
      expect(await db.select().from(schema.proxyLogs).all()).toHaveLength(0);
    } finally {
      occupied.release();
    }
    expect((await app.inject({ method: 'POST', url: '/v1/responses', headers: { authorization: `Bearer ${key.key}` } })).statusCode).toBe(200);
  });

  it('内部HTTP fallback复用已鉴权逻辑请求，不重复计数也不额外占slot', async () => {
    const key = await db.insert(schema.downstreamApiKeys).values({ name: 'last-request', key: 'sk-v2-internal', maxRequests: 1 }).returning().get();
    const auth = await keys.authorizeDownstreamToken(key.key);
    if (!auth.ok) throw new Error('test setup authorization failed');
    await keys.consumeManagedKeyRequest(key.id);
    const lifecycle = runtime.createLogicalRequestLifecycle({ token: auth.token, source: auth.source, keyId: key.id, keyName: key.name, policy: auth.policy });
    try {
      const response = await runtime.runWithLogicalRequest(lifecycle, async () => await app.inject({ method: 'POST', url: '/v1/responses', headers: { authorization: `Bearer ${key.key}` } }));
      expect(response.statusCode).toBe(200);
      expect(await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, key.id)).get()).toMatchObject({ usedRequests: 1, usedCost: 0 });
    } finally {
      lifecycle.release();
    }
    expect((await app.inject({ method: 'POST', url: '/v1/responses', headers: { authorization: `Bearer ${key.key}` } })).statusCode).toBe(403);
  });

  it('鉴权拒绝不消费预算，也不能靠转发header复用内部身份', async () => {
    const key = await db.insert(schema.downstreamApiKeys).values({ name: 'disabled', key: 'sk-v2-disabled', enabled: false }).returning().get();
    const response = await app.inject({ method: 'POST', url: '/v1/responses', headers: { authorization: `Bearer ${key.key}`, 'x-metapi-responses-websocket-transport': '1' } });
    expect(response.statusCode).toBe(403);
    expect(await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, key.id)).get()).toMatchObject({ usedRequests: 0, usedCost: 0 });
  });
});
