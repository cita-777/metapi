import { getRequiredRow, migrateTestDb } from '../test-fixtures/tempDb.js';
import { fetchMock } from '../test-fixtures/undiciMock.js';
import Fastify, { type FastifyInstance } from 'fastify';
import { eq } from 'drizzle-orm';
import { afterAll, assert, beforeAll, beforeEach, expect, it, onTestFinished, vi } from 'vitest';

const { fetch: transport } = await vi.importActual<typeof import('undici')>('undici');
let app: FastifyInstance;
let upstream: FastifyInstance;
let database: typeof import('../db/index.js');
let keyId: number;
let channelId: number;
let requests = 0;
let address: string;
let heldStreamClosed = false;
const redirected = vi.fn();
beforeAll(async () => {
  database = await migrateTestDb();
  const auth = await import('../middleware/auth.js');
  const lifecycle = await import('./logicalRequestLifecycle.js');
  const { config } = await import('../config.js');
  config.authToken = 'admin-gemini';
  config.proxyGlobalConcurrencyLimit = 1;
  config.proxyRequestTimeoutSec = 5;
  config.proxyFirstByteTimeoutSec = 0;
  config.notifyEnabled = false;
  upstream = Fastify({ forceCloseConnections: true });
  const payload = {
    candidates: [{ content: { parts: [{ text: 'verified answer' }] }, finishReason: 'STOP' }],
    usageMetadata: { promptTokenCount: 40, candidatesTokenCount: 10, totalTokenCount: 50 },
  };
  upstream.post('/v1beta/models/*', async (request, reply) => {
    requests += 1;
    const query = new URL(request.url, 'http://local').searchParams;
    if (query.has('redirect')) return reply.redirect(address + '/redirected', 307);
    expect(query.has('key')).toBe(false);
    expect(request.headers['x-goog-api-key']).toBe('upstream-gemini');
    expect(request.headers.authorization).toBeUndefined();
    if (!request.url.includes('streamGenerateContent')) return payload;
    reply.hijack();
    reply.raw.writeHead(200, { 'content-type': 'text/event-stream' });
    if (JSON.stringify(request.body).includes('hold-stream')) {
      reply.raw.on('close', () => {
        heldStreamClosed = true;
      });
      reply.raw.write(`data: ${JSON.stringify(payload)}\n\n`);
      return;
    }
    reply.raw.end(`data: ${JSON.stringify(payload)}\n\n`);
  });
  const upstreamUrl = await upstream.listen({ host: '127.0.0.1', port: 0 });
  const { db, schema } = database;
  const site = await db
    .insert(schema.sites)
    .values({ name: 'Gemini source', url: upstreamUrl, platform: 'gemini' })
    .returning()
    .get();
  const account = await db
    .insert(schema.accounts)
    .values({
      siteId: site.id,
      accessToken: 'upstream-gemini',
      apiToken: 'upstream-gemini',
      extraConfig: '{"credentialMode":"apikey"}',
    })
    .returning()
    .get();
  const route = await db
    .insert(schema.tokenRoutes)
    .values({ modelPattern: 'gemini-test' })
    .returning()
    .get();
  channelId = (
    await db
      .insert(schema.routeChannels)
      .values({ accountId: account.id, routeId: route.id, sourceModel: 'gemini-test' })
      .returning()
      .get()
  ).id;
  app = Fastify({ forceCloseConnections: true });
  app.post('/redirected', async () => { redirected(); return payload; });
  await app.register(async (api) => {
    api.addHook('onRequest', auth.authMiddleware);
    await api.register((await import('../trpc/index.js')).registerAdminRpc);
  });
  await app.register(async (proxy) => {
    proxy.addHook('onRequest', auth.proxyAuthMiddleware);
    lifecycle.registerLogicalRequestLifecycle(proxy, auth.getProxyAuthContext);
    await proxy.register((await import('./surfaces/geminiSurface.js')).geminiProxyRoute);
  });
  address = await app.listen({ host: '127.0.0.1', port: 0 });
  config.port = Number(new URL(address).port);
});
beforeEach(async () => {
  fetchMock.mockReset().mockImplementation(transport);
  requests = 0;
  heldStreamClosed = false;
  const { db, schema } = database;
  await db.delete(schema.proxyLogs).run();
  await db.delete(schema.downstreamApiKeys).run();
  keyId = (
    await db
      .insert(schema.downstreamApiKeys)
      .values({
        name: 'Gemini app',
        key: 'downstream-gemini',
        supportedModels: '["gemini-test"]',
        maxRequests: 1,
      })
      .returning()
      .get()
  ).id;
  await db
    .update(schema.routeChannels)
    .set({ successCount: 0, failCount: 0, cooldownUntil: null })
    .where(eq(schema.routeChannels.id, channelId))
    .run();
  (await import('../services/tokenRouter.js')).invalidateTokenRouterCache();
});

it('Gemini 支持下游查询鉴权，遇到跨源重定向不转发请求', async () => {
  const response = await app.inject({
    method: 'POST',
    url: '/v1beta/models/gemini-test:generateContent?key=downstream-gemini&redirect=1',
    payload: { contents: [{ role: 'user', parts: [{ text: 'hello' }] }] },
  });
  expect(requests).toBe(1);
  expect(redirected).not.toHaveBeenCalled();
  expect(response.statusCode).toBe(502);
});

it.each([false, true])('propagates a real playground stop through loopback, preserves usage and releases the only admission slot (detach after headers: %s)', async (detach) => {
  if (detach) {
    // 两段 HTTP 仍走回环。模拟 fetch 返回响应头后不再监听外部 signal，正文仍在读取。
    const cleanup = new AbortController();
    onTestFinished(() => cleanup.abort());
    fetchMock.mockImplementation(async (url, init) => {
      if (!init?.signal || !String(url).includes(':streamGenerateContent')) return transport(url, init);
      const controller = new AbortController();
      const stop = () => controller.abort();
      init.signal.throwIfAborted();
      init.signal.addEventListener('abort', stop);
      try {
        return await transport(url, { ...init, signal: AbortSignal.any([controller.signal, cleanup.signal]) });
      } finally {
        init.signal.removeEventListener('abort', stop);
      }
    });
  }
  const { db, schema } = database;
  await db
    .update(schema.downstreamApiKeys)
    .set({ maxRequests: 3 })
    .where(eq(schema.downstreamApiKeys.id, keyId))
    .run();
  const controller = new AbortController();
  const response = await fetch(`${address}/api/trpc/playground.stream`, {
    method: 'POST',
    headers: { authorization: 'Bearer admin-gemini', 'content-type': 'application/json' },
    signal: controller.signal,
    body: JSON.stringify({
      method: 'POST',
      path: '/v1beta/models/gemini-test:streamGenerateContent?alt=sse',
      requestKind: 'json',
      downstreamKeyId: keyId,
      stream: true,
      jsonBody: { contents: [{ role: 'user', parts: [{ text: 'hold-stream' }] }] },
    }),
  });
  expect(response.status).toBe(200);
  const reader = response.body?.getReader();
  if (!reader) throw new Error('missing stream');
  const decoder = new TextDecoder();
  let received = '';
  while (!received.includes('verified answer')) {
    const part = await reader.read();
    if (part.done) break;
    received += decoder.decode(part.value, { stream: true });
  }
  expect(received).toContain('verified answer');
  controller.abort();
  await reader.cancel().catch(() => undefined);
  reader.releaseLock();
  await vi.waitFor(async () => {
    expect(heldStreamClosed).toBe(true);
    const logs = await db.select().from(schema.proxyLogs).all();
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatchObject({
      status: 'failed',
      terminationReason: 'client_abort',
      downstreamApiKeyId: keyId,
      totalTokens: 50,
    });
    expect(logs[0]?.estimatedCost).toBeGreaterThan(0);
    expect(
      await db
        .select()
        .from(schema.routeChannels)
        .where(eq(schema.routeChannels.id, channelId))
        .get(),
    ).toMatchObject({ successCount: 0, failCount: 0 });
    expect(
      await db
        .select()
        .from(schema.downstreamApiKeys)
        .where(eq(schema.downstreamApiKeys.id, keyId))
        .get(),
    ).toMatchObject({ usedRequests: 1, usedCost: logs[0]?.estimatedCost });
  });
  const next = await app.inject({
    method: 'POST',
    url: '/api/trpc/playground.run',
    headers: { authorization: 'Bearer admin-gemini' },
    payload: {
      method: 'POST',
      path: '/v1beta/models/gemini-test:generateContent',
      requestKind: 'json',
      downstreamKeyId: keyId,
      jsonBody: { contents: [{ role: 'user', parts: [{ text: 'after-stop' }] }] },
    },
  });
  expect(next.statusCode, next.body).toBe(200);
  expect(requests).toBe(2);
});
afterAll(async () => {
  await app?.close();
  await upstream?.close();
});

it.each([false, true])(
  'bills the actual Gemini usage once through the real loopback (stream=%s)',
  async (stream) => {
    const path = `/v1beta/models/gemini-test:${stream ? 'streamGenerateContent?alt=sse' : 'generateContent'}`;
    const response = await app.inject({
      method: 'POST',
      url: stream ? '/api/trpc/playground.stream' : '/api/trpc/playground.run',
      headers: { authorization: 'Bearer admin-gemini' },
      payload: {
        method: 'POST',
        requestKind: 'json',
        path,
        stream,
        downstreamKeyId: keyId,
        jsonBody: { contents: [{ role: 'user', parts: [{ text: 'test' }] }] },
      },
    });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.body).toContain('verified answer');
    expect(requests).toBe(1);
    await vi.waitFor(async () => {
      const logs = await database.db.select().from(database.schema.proxyLogs).all();
      const key = await getRequiredRow(database.db.select().from(database.schema.downstreamApiKeys)
        .where(eq(database.schema.downstreamApiKeys.id, keyId)));
      expect(logs).toHaveLength(1);
      expect(logs[0]).toMatchObject({
        downstreamApiKeyId: keyId,
        accessTypeSnapshot: 'account',
        terminationReason: 'completed',
        promptTokens: 40,
        completionTokens: 10,
        totalTokens: 50,
      });
      assert(typeof logs[0].estimatedCost === 'number');
      expect(logs[0].estimatedCost).toBeGreaterThan(0);
      expect(key).toMatchObject({ usedRequests: 1 });
      expect(key.usedCost).toBeCloseTo(logs[0].estimatedCost, 10);
      expect(
        await database.db
          .select()
          .from(database.schema.routeChannels)
          .where(eq(database.schema.routeChannels.id, channelId))
          .get(),
      ).toMatchObject({ successCount: 1, failCount: 0 });
    });
  },
);
