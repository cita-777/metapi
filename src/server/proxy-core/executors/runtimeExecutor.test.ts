import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { fetch } from 'undici';
import type { BuiltEndpointRequest } from '../orchestration/endpointFlow.js';

describe('dispatchRuntimeRequest', () => {
  beforeEach(() => {
    fetchMock.mockReset();
  });

  it.each([429, 503, 'transport'])('单次模型探测遇到 Antigravity %s 不换地址或重发', async (failure) => {
    using endpoints = vi.spyOn(await import('../../services/upstreamEndpointDerivation.js'), 'resolveUpstreamEndpointCandidates');
    endpoints.mockResolvedValue(['chat', 'messages']);
    const { probeRuntimeModel } = await import('../../services/runtimeModelProbe.js');
    if (failure === 'transport') fetchMock.mockRejectedValue(new Error('connection closed'));
    else fetchMock.mockImplementation(async () => new Response('No capacity available', { status: Number(failure) }));

    const result = await probeRuntimeModel({
      site: { id: 1, url: 'https://example.com', platform: 'antigravity', apiKey: null },
      account: {
        id: 1, accessToken: 'probe', apiToken: null, extraConfig: null, oauthProvider: 'antigravity',
        oauthAccountKey: 'demo', oauthProjectId: 'example',
      },
      tokenValue: 'probe', modelName: 'gemini-2.5-pro', timeoutMs: 5_000, singleAttempt: true,
    });

    expect(result.status).toBe('inconclusive');
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][1].redirect).toBe('error');
  });

  it('routes standard antigravity runtime requests through daily then sandbox base urls and rewrites the payload fingerprint', async () => {
    const { dispatchRuntimeRequest } = await import('./runtimeExecutor.js');
    const schema = { type: 'object', properties: { parametersJsonSchema: { type: 'string' } } };
    const request: BuiltEndpointRequest = {
      endpoint: 'chat',
      path: '/v1internal:generateContent',
      headers: {
        Authorization: 'Bearer antigravity-token',
        'Content-Type': 'application/json',
        'User-Agent': 'google-api-nodejs-client/9.15.1',
      },
      body: {
        project: 'project-demo',
        model: 'gemini-2.5-pro',
        request: {
          safetySettings: [],
          generationConfig: { maxOutputTokens: 16, temperature: 0 },
          tools: [{ functionDeclarations: [{ name: 'lookup', parametersJsonSchema: schema }] }],
          contents: [
            {
              role: 'user',
              parts: [{ text: 'hello runtime executor' }],
            },
          ],
        },
      },
      runtime: {
        executor: 'antigravity',
        modelName: 'gemini-2.5-pro',
        stream: false,
      },
    };

    fetchMock
      .mockResolvedValueOnce(new Response(JSON.stringify({
        error: { message: 'try fallback base url' },
      }), {
        status: 429,
        headers: { 'content-type': 'application/json' },
      }) as unknown as Awaited<ReturnType<typeof fetch>>)
      .mockResolvedValueOnce(new Response(JSON.stringify({
        response: { responseId: 'ok' },
      }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }) as unknown as Awaited<ReturnType<typeof fetch>>);

    const response = await dispatchRuntimeRequest({
      siteUrl: 'https://cloudcode-pa.googleapis.com',
      request,
      buildInit: (_url, nextRequest) => ({
        method: 'POST',
        headers: nextRequest.headers,
        body: JSON.stringify(nextRequest.body),
      }),
    });

    expect(response.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent');
    expect(fetchMock.mock.calls[1]?.[0]).toBe('https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:generateContent');

    const firstInit = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(firstInit.headers).toMatchObject({
      Authorization: 'Bearer antigravity-token',
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'User-Agent': 'antigravity/1.19.6 darwin/arm64',
    });

    const upstreamBody = JSON.parse(String(firstInit.body));
    expect(upstreamBody).toMatchObject({
      project: 'project-demo',
      model: 'gemini-2.5-pro',
      userAgent: 'antigravity',
      requestType: 'agent',
      request: {
        sessionId: expect.any(String),
        contents: [
          {
            role: 'user',
            parts: [{ text: 'hello runtime executor' }],
          },
        ],
      },
    });
    expect(upstreamBody.requestId).toMatch(/^agent-[0-9a-f-]{36}$/i);
    expect(upstreamBody.request.safetySettings).toBeUndefined();
    expect(upstreamBody.request.generationConfig).toEqual({ temperature: 0 });
    expect(upstreamBody.request.tools).toEqual([{ functionDeclarations: [{ name: 'lookup', parameters: schema }] }]);
  });

  it('routes antigravity gemini-3-pro non-stream requests through the stream endpoint and aggregates SSE back to JSON', async () => {
    const { dispatchRuntimeRequest } = await import('./runtimeExecutor.js');
    const request: BuiltEndpointRequest = {
      endpoint: 'chat',
      path: '/v1internal:streamGenerateContent?alt=sse',
      headers: {
        Authorization: 'Bearer antigravity-token',
        'Content-Type': 'application/json',
      },
      body: {
        project: 'project-demo',
        model: 'gemini-3-pro-low',
        request: {
          contents: [
            {
              role: 'user',
              parts: [{ text: 'hello runtime executor' }],
            },
          ],
        },
      },
      runtime: {
        executor: 'antigravity',
        modelName: 'gemini-3-pro-low',
        stream: false,
        action: 'streamGenerateContent',
      },
    };

    fetchMock.mockResolvedValueOnce(new Response([
      'data: {"response":{"responseId":"antigravity-stream-1","modelVersion":"gemini-3-pro-low","candidates":[{"content":{"role":"model","parts":[{"text":"hello "}]},"index":0}]}}',
      '',
      'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"from antigravity"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":4,"totalTokenCount":9}}}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'), {
      status: 200,
      headers: { 'content-type': 'text/event-stream; charset=utf-8' },
    }) as unknown as Awaited<ReturnType<typeof fetch>>);

    const response = await dispatchRuntimeRequest({
      siteUrl: 'https://cloudcode-pa.googleapis.com',
      request,
      buildInit: (_url, nextRequest) => ({
        method: 'POST',
        headers: nextRequest.headers,
        body: JSON.stringify(nextRequest.body),
      }),
    });

    expect(response.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse');

    const requestInit = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(requestInit.headers).toMatchObject({
      Authorization: 'Bearer antigravity-token',
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
      'User-Agent': 'antigravity/1.19.6 darwin/arm64',
    });

    const upstreamBody = JSON.parse(String(requestInit.body));
    expect(upstreamBody).toMatchObject({
      project: 'project-demo',
      model: 'gemini-3-pro-low',
      userAgent: 'antigravity',
      requestType: 'agent',
    });

    expect(response.headers.get('content-type')).toContain('application/json');
    await expect(response.json()).resolves.toEqual({
      responseId: 'antigravity-stream-1',
      modelVersion: 'gemini-3-pro-low',
      candidates: [
        {
          index: 0,
          content: {
            role: 'model',
            parts: [{ text: 'hello from antigravity' }],
          },
          finishReason: 'STOP',
        },
      ],
      usageMetadata: {
        promptTokenCount: 5,
        candidatesTokenCount: 4,
        totalTokenCount: 9,
      },
    });
  });

  it('aggregates an unterminated trailing SSE event for antigravity non-stream stream-endpoint requests', async () => {
    const { dispatchRuntimeRequest } = await import('./runtimeExecutor.js');
    const request: BuiltEndpointRequest = {
      endpoint: 'chat',
      path: '/v1internal:streamGenerateContent?alt=sse',
      headers: {
        Authorization: 'Bearer antigravity-token',
        'Content-Type': 'application/json',
      },
      body: {
        project: 'project-demo',
        model: 'gemini-3-pro-low',
        request: {
          contents: [
            {
              role: 'user',
              parts: [{ text: 'hello runtime executor' }],
            },
          ],
        },
      },
      runtime: {
        executor: 'antigravity',
        modelName: 'gemini-3-pro-low',
        stream: false,
        action: 'streamGenerateContent',
      },
    };

    fetchMock.mockResolvedValueOnce(new Response([
      'data: {"response":{"responseId":"antigravity-stream-tail","modelVersion":"gemini-3-pro-low","candidates":[{"content":{"role":"model","parts":[{"text":"hello "}]},"index":0}]}}',
      '',
      'data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"tail"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":5,"totalTokenCount":12}}}',
    ].join('\n'), {
      status: 200,
      headers: { 'content-type': 'text/event-stream; charset=utf-8' },
    }) as unknown as Awaited<ReturnType<typeof fetch>>);

    const response = await dispatchRuntimeRequest({
      siteUrl: 'https://cloudcode-pa.googleapis.com',
      request,
      buildInit: (_url, nextRequest) => ({
        method: 'POST',
        headers: nextRequest.headers,
        body: JSON.stringify(nextRequest.body),
      }),
    });

    expect(response.ok).toBe(true);
    await expect(response.json()).resolves.toEqual({
      responseId: 'antigravity-stream-tail',
      modelVersion: 'gemini-3-pro-low',
      candidates: [
        {
          index: 0,
          content: {
            role: 'model',
            parts: [{ text: 'hello tail' }],
          },
          finishReason: 'STOP',
        },
      ],
      usageMetadata: {
        promptTokenCount: 7,
        candidatesTokenCount: 5,
        totalTokenCount: 12,
      },
    });
  });

  it('retries antigravity runtime requests on transport errors before falling back to the next base url', async () => {
    const { dispatchRuntimeRequest } = await import('./runtimeExecutor.js');
    const request: BuiltEndpointRequest = {
      endpoint: 'chat',
      path: '/v1internal:generateContent',
      headers: {
        Authorization: 'Bearer antigravity-token',
        'Content-Type': 'application/json',
      },
      body: {
        project: 'project-demo',
        model: 'gemini-2.5-pro',
        request: {
          contents: [
            {
              role: 'user',
              parts: [{ text: 'hello runtime executor' }],
            },
          ],
        },
      },
      runtime: {
        executor: 'antigravity',
        modelName: 'gemini-2.5-pro',
        stream: false,
      },
    };

    fetchMock
      .mockRejectedValueOnce(new Error('socket hang up'))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        response: { responseId: 'ok' },
      }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }) as unknown as Awaited<ReturnType<typeof fetch>>);

    const response = await dispatchRuntimeRequest({
      siteUrl: 'https://cloudcode-pa.googleapis.com',
      request,
      buildInit: (_url, nextRequest) => ({
        method: 'POST',
        headers: nextRequest.headers,
        body: JSON.stringify(nextRequest.body),
      }),
    });

    expect(response.ok).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent');
    expect(fetchMock.mock.calls[1]?.[0]).toBe('https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:generateContent');
  });

  it('账户执行器给其他协议聚合时拒绝缺少结束原因的 Gemini SSE', async () => {
    const { dispatchRuntimeRequest } = await import('./runtimeExecutor.js');
    fetchMock.mockResolvedValueOnce(new Response('data: {"response":{"candidates":[{"content":{"parts":[{"text":"partial"}]}}]}}\n\n', {
      headers: { 'content-type': 'text/event-stream' },
    }));
    const response = await dispatchRuntimeRequest({
      siteUrl: 'http://localhost', buildInit: () => ({}),
      request: {
        endpoint: 'chat', path: '/v1internal:streamGenerateContent?alt=sse', headers: {}, body: {},
        runtime: { executor: 'antigravity', modelName: 'gemini-3-pro', stream: false, action: 'streamGenerateContent' },
      },
    });
    expect(response.status).toBe(502);
    expect(await response.text()).not.toContain('partial');
  });
});
