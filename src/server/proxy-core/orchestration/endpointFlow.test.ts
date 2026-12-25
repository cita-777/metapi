import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { fetch } from 'undici';
import type { BuiltEndpointRequest, EndpointFlowFailure } from './endpointFlow.js';
import { isEndpointNotFoundFailure, selectEndpointFlowFailure } from './endpointFlow.js';

vi.mock('../../services/siteProxy.js', () => ({
  withSiteProxyRequestInit: async (_targetUrl: string, init: RequestInit) => init,
}));

function requestFor(path: string): BuiltEndpointRequest {
  return {
    endpoint: 'responses',
    path,
    headers: { 'content-type': 'application/json' },
    body: { model: 'gpt-5.2', input: 'hello' },
  };
}

function toUndiciResponse(response: Response): Awaited<ReturnType<typeof fetch>> {
  return response as unknown as Awaited<ReturnType<typeof fetch>>;
}

describe('executeEndpointFlow', () => {
  let executeEndpointFlow: (input: any) => Promise<any>;

  beforeEach(async () => {
    if (!executeEndpointFlow) {
      ({ executeEndpointFlow } = await import('./endpointFlow.js'));
    }
  });

  beforeEach(() => {
    fetchMock.mockReset();
  });

  it('returns the first successful upstream response', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses'],
      buildRequest: () => requestFor('/v1/responses'),
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.upstreamPath).toBe('/v1/responses');
    }
    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://example.com/v1/responses');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('uses the injected dispatchRequest hook instead of the default fetch path', async () => {
    const dispatchRequest = vi.fn(async () => toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses'],
      buildRequest: () => requestFor('/v1/responses'),
      dispatchRequest,
    });

    expect(result.ok).toBe(true);
    expect(dispatchRequest).toHaveBeenCalledTimes(1);
    expect(dispatchRequest.mock.calls[0]?.[1]).toBe('https://example.com/v1/responses');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('avoids duplicated /v1 when base url already ends with /v1', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    await executeEndpointFlow({
      siteUrl: 'https://api.example.com/v1',
      endpointCandidates: ['chat'],
      buildRequest: () => ({ ...requestFor('/v1/chat/completions'), endpoint: 'chat' }),
    });

    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://api.example.com/v1/chat/completions');
  });

  it('avoids duplicated /v1 when base url already ends with /api/v1', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    await executeEndpointFlow({
      siteUrl: 'https://openrouter.ai/api/v1',
      endpointCandidates: ['chat'],
      buildRequest: () => ({ ...requestFor('/v1/chat/completions'), endpoint: 'chat' }),
    });

    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://openrouter.ai/api/v1/chat/completions');
  });

  it('keeps a configured v3 Coding Plan base path without appending /v1', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    await executeEndpointFlow({
      siteUrl: 'https://ark.cn-beijing.volces.com/api/coding/v3',
      endpointCandidates: ['chat'],
      buildRequest: () => ({ ...requestFor('/v1/chat/completions'), endpoint: 'chat' }),
    });

    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://ark.cn-beijing.volces.com/api/coding/v3/chat/completions');
  });

  it('keeps url well-formed when base url includes query/hash', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    await executeEndpointFlow({
      siteUrl: 'https://api.example.com/v1?foo=1#keep',
      endpointCandidates: ['chat'],
      buildRequest: () => ({ ...requestFor('/v1/chat/completions'), endpoint: 'chat' }),
    });

    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://api.example.com/v1/chat/completions?foo=1#keep');
  });

  it('downgrades to next endpoint when policy allows', async () => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: 'unsupported endpoint', type: 'invalid_request_error' },
      }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })));

    const downgradedPaths: string[] = [];
    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses', 'chat'],
      buildRequest: (endpoint) => endpoint === 'responses'
        ? requestFor('/v1/responses')
        : { ...requestFor('/v1/chat/completions'), endpoint },
      shouldDowngrade: () => true,
      onDowngrade: (ctx) => {
        downgradedPaths.push(ctx.request.path);
      },
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.upstreamPath).toBe('/v1/chat/completions');
    }
    expect(downgradedPaths).toEqual(['/v1/responses']);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('does not downgrade to the next endpoint when cross protocol fallback is disabled', async () => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: 'unsupported endpoint', type: 'invalid_request_error' },
      }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })));

    const onDowngrade = vi.fn();
    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses', 'chat'],
      buildRequest: (endpoint) => endpoint === 'responses'
        ? requestFor('/v1/responses')
        : { ...requestFor('/v1/chat/completions'), endpoint },
      shouldDowngrade: () => true,
      disableCrossProtocolFallback: true,
      onDowngrade,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(404);
      expect(result.errText).toContain('/v1/responses');
    }
    expect(onDowngrade).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('emits attempt callbacks for failed and successful endpoint probes', async () => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: 'unsupported endpoint', type: 'invalid_request_error' },
      }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })));

    const onAttemptFailure = vi.fn();
    const onAttemptSuccess = vi.fn();

    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses', 'chat'],
      buildRequest: (endpoint) => endpoint === 'responses'
        ? requestFor('/v1/responses')
        : { ...requestFor('/v1/chat/completions'), endpoint },
      shouldDowngrade: () => true,
      onAttemptFailure,
      onAttemptSuccess,
    });

    expect(result.ok).toBe(true);
    expect(onAttemptFailure).toHaveBeenCalledTimes(1);
    expect(onAttemptFailure.mock.calls[0]?.[0]?.request?.path).toBe('/v1/responses');
    expect(onAttemptSuccess).toHaveBeenCalledTimes(1);
    expect(onAttemptSuccess.mock.calls[0]?.[0]?.request?.path).toBe('/v1/chat/completions');
  });

  it('stops same-site endpoint fallback when the failure is classified as a site outage', async () => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: 'Service temporarily unavailable', type: 'upstream_error' },
      }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })));

    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses', 'chat'],
      buildRequest: (endpoint) => endpoint === 'responses'
        ? requestFor('/v1/responses')
        : { ...requestFor('/v1/chat/completions'), endpoint },
      shouldAbortRemainingEndpoints: () => true,
      shouldDowngrade: () => true,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(503);
      expect(result.errText).toContain('Service temporarily unavailable');
    }
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('accepts recovered response from tryRecover hook', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
      error: { message: 'upstream_error', type: 'upstream_error' },
    }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })));

    const recovered = toUndiciResponse(new Response(JSON.stringify({ ok: 'recovered' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses'],
      buildRequest: () => requestFor('/v1/responses'),
      tryRecover: async () => ({
        upstream: recovered,
        upstreamPath: '/v1/responses',
      }),
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.upstreamPath).toBe('/v1/responses');
    }
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('uses recovered request metadata for success callbacks', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
      error: { message: 'upstream_error', type: 'upstream_error' },
    }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })));

    const recovered = toUndiciResponse(new Response(JSON.stringify({ ok: 'recovered' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));
    const onAttemptSuccess = vi.fn();

    await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses'],
      buildRequest: () => requestFor('/v1/responses'),
      tryRecover: async () => ({
        upstream: recovered,
        upstreamPath: '/v1/messages',
        request: { ...requestFor('/v1/messages'), endpoint: 'messages' },
      }),
      onAttemptSuccess,
    });

    expect(onAttemptSuccess).toHaveBeenCalledTimes(1);
    expect(onAttemptSuccess.mock.calls[0]?.[0]?.request?.path).toBe('/v1/messages');
    expect(onAttemptSuccess.mock.calls[0]?.[0]?.targetUrl).toBe('https://example.com/v1/messages');
  });

  it('does not let attempt hook failures change routing', async () => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: 'unsupported endpoint', type: 'invalid_request_error' },
      }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })));

    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses', 'chat'],
      buildRequest: (endpoint) => endpoint === 'responses'
        ? requestFor('/v1/responses')
        : { ...requestFor('/v1/chat/completions'), endpoint },
      shouldDowngrade: () => true,
      onAttemptFailure: async () => {
        throw new Error('failure hook should be ignored');
      },
      onAttemptSuccess: async () => {
        throw new Error('success hook should be ignored');
      },
    });

    expect(result.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('uses proxyUrl for the default fetch path when no dispatch hook is provided', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    await executeEndpointFlow({
      siteUrl: 'https://example.com',
      proxyUrl: 'https://proxy.internal/base',
      endpointCandidates: ['responses'],
      buildRequest: () => requestFor('/v1/responses'),
    });

    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://proxy.internal/base/v1/responses');
  });
  it('normalizes proxyUrl with versioned base paths instead of duplicating path segments', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })));

    await executeEndpointFlow({
      siteUrl: 'https://example.com',
      proxyUrl: 'https://proxy.internal/api/v1?mode=relay#frag',
      endpointCandidates: ['responses'],
      buildRequest: () => requestFor('/v1/responses'),
    });

    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://proxy.internal/api/v1/responses?mode=relay#frag');
  });
  it('returns normalized final error when all endpoints fail', async () => {
    fetchMock.mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
      error: { message: 'upstream_error', type: 'upstream_error' },
    }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })));

    const result = await executeEndpointFlow({
      siteUrl: 'https://example.com',
      endpointCandidates: ['responses'],
      buildRequest: () => requestFor('/v1/responses'),
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(400);
      expect(result.errText).toContain('[upstream:/v1/responses]');
      expect(result.errText).toContain('Upstream returned HTTP 400');
    }
  });

  it('主端点返回 503 且回退端点仅返回路径 404 时保留主端点错误', async () => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: '当前分组上游负载已饱和，请稍后再试' },
      }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: '404 page not found' },
      }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: 'not found' },
      }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })));

    const attemptedPaths: string[] = [];
    const recordedAttemptStatuses: Array<{ path: string; status: number }> = [];
    const result = await executeEndpointFlow({
      siteUrl: 'https://relay.example.test',
      endpointCandidates: ['chat', 'messages', 'responses'],
      buildRequest: (endpoint: 'chat' | 'messages' | 'responses') => {
        const path = endpoint === 'chat'
          ? '/v1/chat/completions'
          : endpoint === 'messages'
            ? '/v1/messages'
            : '/v1/responses';
        attemptedPaths.push(path);
        return { ...requestFor(path), endpoint };
      },
      shouldDowngrade: () => true,
      onAttemptFailure: (ctx: { request: { path: string }; response: { status: number } }) => {
        recordedAttemptStatuses.push({ path: ctx.request.path, status: ctx.response.status });
      },
    });

    expect(attemptedPaths).toEqual(['/v1/chat/completions', '/v1/messages', '/v1/responses']);
    expect(recordedAttemptStatuses).toEqual([
      { path: '/v1/chat/completions', status: 503 },
      { path: '/v1/messages', status: 404 },
      { path: '/v1/responses', status: 404 },
    ]);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(503);
      expect(result.errText).toContain('[upstream:/v1/chat/completions]');
      expect(result.errText).toContain('当前分组上游负载已饱和');
      expect(result.rawErrText).toContain('当前分组上游负载已饱和');
    }
  });

  it('首个端点路径 404、中间端点 503、末位端点路径 404 时保留中间 503', async () => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: '404 page not found' },
      }), { status: 404, headers: { 'content-type': 'application/json' } })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: '当前分组上游负载已饱和' },
      }), { status: 503, headers: { 'content-type': 'application/json' } })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: 'not found' },
      }), { status: 404, headers: { 'content-type': 'application/json' } })));

    const result = await executeEndpointFlow({
      siteUrl: 'https://relay.example.test',
      endpointCandidates: ['responses', 'chat', 'messages'],
      buildRequest: (endpoint: 'chat' | 'messages' | 'responses') => ({
        ...requestFor(endpoint === 'chat' ? '/v1/chat/completions' : `/v1/${endpoint}`),
        endpoint,
      }),
      shouldDowngrade: () => true,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(503);
      expect(result.errText).toContain('[upstream:/v1/chat/completions]');
      expect(result.errText).toContain('当前分组上游负载已饱和');
    }
  });

  it.each([
    {
      name: '后续端点返回 401 鉴权错误时返回后者',
      secondStatus: 401,
      secondBody: JSON.stringify({ error: { message: 'invalid api key' } }),
      expectedStatus: 401,
      expectedSnippet: 'invalid api key',
    },
    {
      name: '后续端点返回 403 拒绝访问时返回后者',
      secondStatus: 403,
      secondBody: JSON.stringify({ error: { message: 'forbidden' } }),
      expectedStatus: 403,
      expectedSnippet: 'forbidden',
    },
    {
      name: '后续端点返回 429 限流错误时返回后者',
      secondStatus: 429,
      secondBody: JSON.stringify({ error: { message: 'rate limit exceeded' } }),
      expectedStatus: 429,
      expectedSnippet: 'rate limit exceeded',
    },
    {
      name: '后续端点返回 404 模型不存在时返回后者',
      secondStatus: 404,
      secondBody: JSON.stringify({ error: { message: 'The model `gpt-5.2` does not exist', code: 'model_not_found' } }),
      expectedStatus: 404,
      expectedSnippet: 'does not exist',
    },
  ])('$name', async ({ secondStatus, secondBody, expectedStatus, expectedSnippet }) => {
    fetchMock
      .mockResolvedValueOnce(toUndiciResponse(new Response(JSON.stringify({
        error: { message: '当前分组上游负载已饱和' },
      }), { status: 503, headers: { 'content-type': 'application/json' } })))
      .mockResolvedValueOnce(toUndiciResponse(new Response(secondBody, {
        status: secondStatus,
        headers: { 'content-type': 'application/json' },
      })));

    const result = await executeEndpointFlow({
      siteUrl: 'https://relay.example.test',
      endpointCandidates: ['chat', 'responses'],
      buildRequest: (endpoint: 'chat' | 'responses') => ({
        ...requestFor(endpoint === 'chat' ? '/v1/chat/completions' : '/v1/responses'),
        endpoint,
      }),
      shouldDowngrade: () => true,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(expectedStatus);
      expect(result.errText).toContain('[upstream:/v1/responses]');
      expect(result.errText).toContain(expectedSnippet);
    }
  });
});

describe('isEndpointNotFoundFailure 与 selectEndpointFlowFailure', () => {
  const failure = (
    status: number,
    path: string,
    rawErrText: string,
    extra: Partial<EndpointFlowFailure> = {},
  ): EndpointFlowFailure => ({
    ok: false,
    status,
    errText: `[upstream:${path}] Upstream returned HTTP ${status}: ${rawErrText}`,
    rawErrText,
    ...extra,
  });

  it.each([
    { name: '404 空响应体', status: 404, body: '', expected: true },
    { name: '404 通用页面不存在', status: 404, body: '404 page not found', expected: true },
    { name: '404 JSON not_found_error', status: 404, body: '{"error":{"message":"Not Found","type":"not_found_error"}}', expected: true },
    { name: '404 无效路径', status: 404, body: '{"error":{"message":"Invalid URL (POST /v1/responses)"}}', expected: true },
    { name: '404 HTML 网关页', status: 404, body: '<html><title>404 Not Found</title></html>', expected: true },
    { name: '405 Method Not Allowed', status: 405, body: '{"error":{"message":"Method Not Allowed"}}', expected: true },
    { name: '501 Not Implemented', status: 501, body: '{"error":{"message":"Not Implemented"}}', expected: true },
    { name: '400 unsupported endpoint', status: 400, body: '{"error":{"message":"unsupported endpoint /v1/responses"}}', expected: true },
    { name: '400 unknown endpoint', status: 400, body: '{"error":{"message":"unknown endpoint"}}', expected: true },
    { name: '400 no route matched', status: 400, body: '{"error":{"message":"no route matched"}}', expected: true },
    { name: '400 endpoint_not_found', status: 400, body: '{"error":{"code":"endpoint_not_found"}}', expected: true },
    { name: '404 英文模型不存在', status: 404, body: '{"error":{"message":"The model `gpt-5` does not exist"}}', expected: false },
    { name: '404 model_not_found', status: 404, body: '{"error":{"code":"model_not_found","message":"Model not found"}}', expected: false },
    { name: '404 no such model', status: 404, body: '{"error":{"message":"no such model: gpt-5"}}', expected: false },
    { name: '404 中文模型不存在', status: 404, body: '{"error":{"message":"模型不存在"}}', expected: false },
    { name: '404 Gemini models/xxx is not found', status: 404, body: '{"error":{"message":"models/gpt-5 is not found for API version v1beta"}}', expected: false },
    { name: '404 反引号包裹的带斜杠模型名', status: 404, body: '{"error":{"message":"Model `org/llama-3` not found"}}', expected: false },
    { name: '404 转义双引号包裹的带斜杠模型名', status: 404, body: '{"error":{"message":"Model \\"org/llama-3\\" was not found"}}', expected: false },
    { name: '404 不带引号的多段模型名', status: 404, body: 'model: org/team/llama-3 is not found', expected: false },
    { name: '404 提到 model 的绝对路径', status: 404, body: 'model route /v1/responses not found', expected: true },
    { name: '404 引号包裹的绝对路径', status: 404, body: 'model "/v1/responses" not found', expected: true },
    { name: '404 不带前导斜杠的版本路径', status: 404, body: 'model v1/responses not found', expected: true },
    { name: '404 完整网址', status: 404, body: 'model https://api.example.com/v1/responses not found', expected: true },
    { name: '401 鉴权失败', status: 401, body: '{"error":{"message":"invalid api key"}}', expected: false },
    { name: '403 权限拒绝', status: 403, body: '{"error":{"message":"forbidden"}}', expected: false },
    { name: '403 dispatch denied 仍保持 403 语义', status: 403, body: '{"error":{"message":"does not allow /v1/responses dispatch"}}', expected: false },
    { name: '429 限流', status: 429, body: '{"error":{"message":"rate limit exceeded"}}', expected: false },
    { name: '400 参数校验失败', status: 400, body: '{"error":{"message":"invalid request body"}}', expected: false },
    { name: '400 不支持所选模型', status: 400, body: '{"error":{"message":"当前 API 不支持所选模型 claude-4"}}', expected: false },
    { name: '408 首字节超时', status: 408, body: 'first byte timeout', expected: false },
    { name: '500 服务端错误', status: 500, body: '{"error":{"message":"internal server error"}}', expected: false },
    { name: '502 网关错误', status: 502, body: 'bad gateway', expected: false },
    { name: '503 上游负载饱和', status: 503, body: '{"error":{"message":"当前分组上游负载已饱和"}}', expected: false },
  ])('端点不存在判定：$name -> $expected', ({ status, body, expected }) => {
    expect(isEndpointNotFoundFailure(status, body)).toBe(expected);
  });

  it.each([
    {
      name: '首次失败直接返回当前错误',
      previous: null,
      current: failure(404, '/v1/responses', '404 page not found'),
      expectedPick: 'current',
    },
    {
      name: '前有 503 负载饱和、后为 404 路径不存在时保留前者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(404, '/v1/responses', '{"error":{"message":"404 page not found"}}'),
      expectedPick: 'previous',
    },
    {
      name: '前有 503 负载饱和、后为 405 时保留前者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(405, '/v1/messages', 'Method Not Allowed'),
      expectedPick: 'previous',
    },
    {
      name: '前有 503 负载饱和、后为 501 时保留前者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(501, '/v1/responses', 'Not Implemented'),
      expectedPick: 'previous',
    },
    {
      name: '前有 408 首字节超时、后为 404 路径不存在时保留前者与超时标记',
      previous: failure(408, '/v1/responses', 'first byte timeout', { attemptTimedOut: true }),
      current: failure(404, '/v1/chat/completions', 'not found'),
      expectedPick: 'previous',
    },
    {
      name: '前有 503、后为 401 时返回后者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(401, '/v1/responses', '{"error":{"message":"invalid api key"}}'),
      expectedPick: 'current',
    },
    {
      name: '前有 503、后为 403 时返回后者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(403, '/v1/responses', '{"error":{"message":"forbidden"}}'),
      expectedPick: 'current',
    },
    {
      name: '前有 503、后为 429 时返回后者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(429, '/v1/responses', '{"error":{"message":"rate limit exceeded"}}'),
      expectedPick: 'current',
    },
    {
      name: '前有 503、后为 404 模型不存在时返回后者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(404, '/v1/responses', '{"error":{"message":"The model `gpt-5` does not exist"}}'),
      expectedPick: 'current',
    },
    {
      name: '前有 503、后为 502 时返回后者',
      previous: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      current: failure(502, '/v1/responses', 'bad gateway'),
      expectedPick: 'current',
    },
    {
      name: '首个端点为路径 404、后续为 503 时返回后者',
      previous: failure(404, '/v1/responses', '404 page not found'),
      current: failure(503, '/v1/chat/completions', '{"error":{"message":"当前分组上游负载已饱和"}}'),
      expectedPick: 'current',
    },
    {
      name: '首个端点为 405、后续为 401 时返回后者',
      previous: failure(405, '/v1/responses', 'Method Not Allowed'),
      current: failure(401, '/v1/chat/completions', '{"error":{"message":"invalid api key"}}'),
      expectedPick: 'current',
    },
    {
      name: '前后均为路径 404 时保持返回后者',
      previous: failure(404, '/v1/messages', '404 page not found'),
      current: failure(404, '/v1/responses', 'not found'),
      expectedPick: 'current',
    },
  ])('错误选择：$name', ({ previous, current, expectedPick }) => {
    const picked = selectEndpointFlowFailure(previous, current);
    expect(picked).toBe(expectedPick === 'previous' ? previous : current);
  });
});
