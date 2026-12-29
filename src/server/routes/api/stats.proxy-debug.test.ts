import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

type DbModule = typeof import('../../db/index.js');
type StoreModule = typeof import('../../services/proxyDebugTraceStore.js');

describe('stats proxy debug api', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let store: StoreModule;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const storeModule = await import('../../services/proxyDebugTraceStore.js');
    const rpcModule = await import('../../trpc/index.js');

    store = storeModule;

    app = await createRouteApp(rpcModule.registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.proxyDebugAttempts).run();
    await db.delete(schema.proxyDebugTraces).run();
  });

  it('lists and returns proxy debug traces with attempt details', async () => {
    const trace = await store.createProxyDebugTrace({
      downstreamPath: '/v1/chat/completions',
      clientKind: 'codex',
      sessionId: 'sess-9',
      traceHint: 'trace-x',
      requestedModel: 'gpt-4.1',
      requestHeaders: { authorization: 'Bearer test' },
      requestBody: { model: 'gpt-4.1', nested: { access_token: 'private-value' } },
    });
    await store.insertProxyDebugAttempt({
      traceId: trace.id,
      attemptIndex: 0,
      endpoint: 'chat',
      requestPath: '/v1/chat/completions',
      targetUrl: 'https://example.com/v1/chat/completions',
      runtimeExecutor: 'default',
      requestHeaders: { authorization: 'Bearer test' },
      requestBody: { model: 'gpt-4.1', nested: { access_token: 'private-value' } },
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: { id: 'chatcmpl_123' },
      rawErrorText: 'Authorization: Bearer private-value',
      recoverApplied: false,
      downgradeDecision: false,
      downgradeReason: null,
      memoryWrite: { action: 'success', preferredEndpoint: 'chat' },
    });
    await store.finalizeProxyDebugTrace(trace.id, {
      finalStatus: 'success',
      finalHttpStatus: 200,
      finalUpstreamPath: '/v1/chat/completions',
      finalResponseHeaders: { 'content-type': 'application/json' },
      finalResponseBody: { id: 'chatcmpl_123' },
    });

    const listResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/usage.traces?input=%7B%22limit%22%3A10%7D',
    });
    expect(listResponse.statusCode).toBe(200);
    const listBody = listResponse.json().result.data as { items?: Array<{ id: number; finalStatus: string }> };
    expect(listBody.items).toHaveLength(1);
    expect(listBody.items?.[0]?.finalStatus).toBe('success');

    const detailResponse = await app.inject({
      method: 'GET',
      url: `/api/trpc/usage.trace?input=${encodeURIComponent(JSON.stringify({ id: trace.id }))}`,
    });
    expect(detailResponse.statusCode).toBe(200);
    const detailBody = detailResponse.json().result.data as {
      trace?: { requestedModel?: string; sessionId?: string };
      attempts?: Array<{ endpoint?: string; responseStatus?: number }>;
    };
    expect(detailBody.trace).toMatchObject({
      requestedModel: 'gpt-4.1',
    });
    for (const body of [listResponse.body, detailResponse.body]) {
      expect(body).not.toContain('sess-9');
      expect(body).not.toContain('trace-x');
      expect(body).not.toContain('private-value');
    }
    expect(detailBody.attempts?.[0]).toMatchObject({
      endpoint: 'chat',
      responseStatus: 200,
    });
  });
});
