import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { Response } from 'undici';

type DbModule = typeof import('../db/index.js');
type StoreModule = typeof import('./proxyDebugTraceStore.js');

describe('proxyDebugTraceStore', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let store: StoreModule;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const storeModule = await import('./proxyDebugTraceStore.js');
    store = storeModule;
  });

  beforeEach(async () => {
    await db.delete(schema.proxyDebugAttempts).run();
    await db.delete(schema.proxyDebugTraces).run();
  });

  it('会话和尝试在写入前过滤凭据与内部请求头，保留普通请求头且不修改输入', async () => {
    const credentials = {
      Authorization: 'Bearer developer-token',
      'Proxy-Authorization': 'proxy-token',
      'X-Api-Key': 'api-token',
      'X-GOOG-API-KEY': 'google-token',
      'Anthropic-Api-Key': 'fixture-anthropic',
      'OpenAI-Api-Key': 'fixture-openai',
      'X-Claude-Auth-Token': 'fixture-claude',
      'X-Stainless-Secret': 'fixture-stainless',
      Cookie: 'session=fixture',
      'X-MetaPi-Internal': 'internal',
      Connection: 'x-stainless-os, X-App',
      TE: 'trailers',
      'Keep-Alive': 'timeout=5',
      Upgrade: 'other',
      'X-Stainless-OS': 'local',
      'x-app': 'private',
    };
    const upstreamHeaders = new Headers({ ...credentials, 'content-type': 'application/json' });
    const trace = await store.createProxyDebugTrace({
      downstreamPath: '/v1/responses',
      clientKind: 'codex',
      sessionId: 'sess-1',
      traceHint: 'trace-abc',
      requestedModel: 'gpt-4o',
      downstreamApiKeyId: 7,
      requestHeaders: {
        ...credentials,
        'x-client': 'Codex Desktop',
      },
      requestBody: {
        model: 'gpt-4o',
        input: [{ role: 'user', content: 'hello' }],
      },
    });

    await store.updateProxyDebugTraceSelection(trace.id, {
      stickySessionKey: 'key:7|codex|/v1/responses|gpt-4o|sess-1',
      stickyHitChannelId: 12,
      selectedChannelId: 12,
      selectedRouteId: 99,
      selectedAccountId: 33,
      selectedSiteId: 8,
      selectedSitePlatform: 'codex',
    });

    await store.updateProxyDebugTraceCandidates(trace.id, {
      endpointCandidates: ['responses', 'chat'],
      endpointRuntimeState: {
        preferredEndpoint: 'responses',
        blockedEndpoints: [],
      },
      decisionSummary: {
        reason: 'platform default + sticky session',
      },
    });

    const attempt = await store.insertProxyDebugAttempt({
      traceId: trace.id,
      attemptIndex: 0,
      endpoint: 'responses',
      requestPath: '/responses',
      targetUrl: 'https://chatgpt.com/backend-api/codex/responses',
      runtimeExecutor: 'codex',
      requestHeaders: upstreamHeaders,
      requestBody: {
        model: 'gpt-4o',
        store: false,
      },
      responseStatus: 403,
      responseHeaders: {
        'content-type': 'application/json',
      },
      responseBody: {
        error: {
          message: 'forbidden',
        },
      },
      rawErrorText: '{"error":{"message":"forbidden"}}',
      recoverApplied: false,
      downgradeDecision: true,
      downgradeReason: '[upstream:/responses] forbidden',
      memoryWrite: {
        action: 'failure',
        blockedEndpoint: 'responses',
      },
    });

    expect(attempt.id).toBeGreaterThan(0);

    await store.finalizeProxyDebugTrace(trace.id, {
      finalStatus: 'failed',
      finalHttpStatus: 503,
      finalUpstreamPath: '/responses',
      finalResponseHeaders: {
        'content-type': 'application/json',
      },
      finalResponseBody: {
        error: {
          message: 'Channel busy',
        },
      },
    });

    const list = await store.listProxyDebugTraces({ limit: 20 });
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({
      requestedModel: 'gpt-4o',
      downstreamPath: '/v1/responses',
      clientKind: 'codex',
      sessionId: 'sess-1',
      selectedChannelId: 12,
      finalStatus: 'failed',
      finalHttpStatus: 503,
      finalUpstreamPath: '/responses',
    });

    const detail = await store.getProxyDebugTraceDetail(trace.id);
    expect(JSON.parse(detail?.trace.requestHeadersJson || 'null')).toEqual({ 'x-client': 'Codex Desktop' });
    expect(detail?.trace.requestBodyJson || '').toContain('"hello"');
    expect(detail?.trace.finalResponseBodyJson || '').toContain('Channel busy');
    expect(detail?.attempts).toHaveLength(1);
    expect(JSON.parse(detail?.attempts[0]?.requestHeadersJson || 'null')).toEqual({ 'content-type': 'application/json' });
    expect(upstreamHeaders.get('authorization')).toBe(credentials.Authorization);
    expect(detail?.attempts[0]?.responseBodyJson || '').toContain('forbidden');
    expect(detail?.attempts[0]).toMatchObject({
      endpoint: 'responses',
      runtimeExecutor: 'codex',
      responseStatus: 403,
      downgradeDecision: true,
    });
  });

  it('Gemini 调试地址清除每个 key 的值，保留路径、其他参数和原始编码', async () => {
    const path = '/v1beta/models/demo:generateContent?key=first&alt=sse&name=a%20b&key=second&k%65y=third&label=?key=kept';
    const cleaned = '/v1beta/models/demo:generateContent?key=&alt=sse&name=a%20b&key=&k%65y=&label=?key=kept';
    const trace = await store.createProxyDebugTrace({ downstreamPath: path });
    await store.insertProxyDebugAttempt({
      traceId: trace.id, attemptIndex: 0, endpoint: 'gemini',
      requestPath: path, targetUrl: 'https://example.com' + path,
    });
    await store.updateProxyDebugAttempt(trace.id, 0, { downgradeDecision: true });
    await store.finalizeProxyDebugTrace(trace.id, { finalUpstreamPath: path });
    const detail = await store.getProxyDebugTraceDetail(trace.id);
    expect(detail?.attempts[0]).toMatchObject({ targetUrl: 'https://example.com' + cleaned, requestPath: cleaned });
    expect(detail?.trace).toMatchObject({ downstreamPath: cleaned, finalUpstreamPath: cleaned });
  });

  it('stores truncated debug payload previews as valid JSON text for json-capable databases', async () => {
    const trace = await store.createProxyDebugTrace({
      downstreamPath: '/v1/responses',
      clientKind: 'codex',
      requestedModel: 'gpt-5.4',
      requestHeaders: {
        authorization: 'Bearer developer-token',
        'x-debug-context': 'x'.repeat(5000),
        'x-client': 'Codex Desktop',
      },
      requestBody: {
        model: 'gpt-5.4',
        input: [{ role: 'user', content: 'hello '.repeat(2000) }],
      },
      maxBodyBytes: 1024,
    });

    const detail = await store.getProxyDebugTraceDetail(trace.id);
    const headersPayload = JSON.parse(detail?.trace.requestHeadersJson || 'null');
    const bodyPayload = JSON.parse(detail?.trace.requestBodyJson || 'null');

    expect(headersPayload).toMatchObject({
      __metapiTruncated: true,
    });
    expect(typeof headersPayload.preview).toBe('string');
    expect(headersPayload.preview).toContain('x-debug-context');
    expect(headersPayload.preview).not.toContain('authorization');

    expect(bodyPayload).toMatchObject({
      __metapiTruncated: true,
    });
    expect(typeof bodyPayload.preview).toBe('string');
    expect(bodyPayload.preview).toContain('"model": "gpt-5.4"');
  });

  it('normalizes undici response headers for proxy debug capture', () => {
    const response = new Response('ok', {
      headers: {
        'content-type': 'application/json',
        'x-trace-id': 'trace-123',
      },
    });

    expect(store.normalizeProxyDebugResponseHeaders(response.headers)).toEqual({
      'content-type': 'application/json',
      'x-trace-id': 'trace-123',
    });
  });
});
