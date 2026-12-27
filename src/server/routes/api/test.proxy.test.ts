import '../../test-fixtures/isolatedDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { once } from 'node:events';
import { zstdCompressSync } from 'node:zlib';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { getKeyMock } = vi.hoisted(() => ({ getKeyMock: vi.fn() }));
vi.mock('../../services/downstreamApiKeyService.js', () => ({ getDownstreamApiKeyById: getKeyMock }));

describe('testRoutes proxy tester transport', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    const { testRoutes } = await import('./test.js');
    app = Fastify();
    await app.register(testRoutes);
  });

  beforeEach(() => {
    fetchMock.mockReset();
    getKeyMock.mockReset();
  });

  afterAll(async () => {
    await app.close();
  });

  it('rejects proxy test paths outside the whitelist', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy',
      payload: {
        method: 'POST',
        path: '/api/accounts?key=private',
        requestKind: 'json',
        stream: false,
        jobMode: false,
        rawMode: false,
        jsonBody: {},
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toEqual({
      error: {
        message: '不支持测试此请求路径：/api/accounts',
        type: 'validation_error',
      },
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ['/v1/chat/completions', 'Authorization', 'Bearer sk-selected'],
    ['/v1/messages', 'x-api-key', 'sk-selected'],
    ['/v1beta/models/gemini:generateContent', 'x-goog-api-key', 'sk-selected'],
  ])('uses the server-resolved downstream key for %s without trusted tester overrides', async (path, header, value) => {
    getKeyMock.mockResolvedValue({ id: 7, key: 'sk-selected' });
    fetchMock.mockResolvedValue(new Response('{}', { headers: { 'content-type': 'application/json' } }));
    const response = await app.inject({
      method: 'POST', url: '/api/test/proxy',
      headers: { authorization: 'Bearer private-admin', 'x-api-key': 'private-api', 'x-goog-api-key': 'private-google' },
      payload: { method: 'POST', path, requestKind: 'json', downstreamKeyId: 7, jsonBody: {} },
    });
    expect(response.statusCode).toBe(200);
    expect(getKeyMock).toHaveBeenCalledWith(7);
    expect(fetchMock.mock.calls[0]?.[1].headers).toMatchObject({ [header]: value });
    expect(fetchMock.mock.calls[0]?.[1].headers).not.toHaveProperty('x-metapi-tester-request');
    expect(JSON.stringify(fetchMock.mock.calls[0]?.[1].headers)).not.toContain('private-');
    if (header === 'x-goog-api-key') {
      const init = fetchMock.mock.calls[0]?.[1];
      expect(init.redirect).toBe('error');
      expect(new Headers(init.headers).has('authorization')).toBe(false);
      expect(new Headers(init.headers).has('x-api-key')).toBe(false);
    }
  });

  it('rejects mixed identities and never falls back when a downstream key is missing', async () => {
    const mixed = await app.inject({ method: 'POST', url: '/api/test/proxy', payload: { path: '/v1/messages', downstreamKeyId: 7, forcedChannelId: 1 } });
    expect(mixed.statusCode).toBe(400);
    getKeyMock.mockResolvedValue(null);
    const missing = await app.inject({ method: 'POST', url: '/api/test/proxy/stream', payload: { path: '/v1/messages', downstreamKeyId: 7 } });
    expect(missing.statusCode).toBe(404);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('forwards raw json bodies without dropping unknown fields', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      object: 'response',
      output_text: 'ok',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy',
      payload: {
        method: 'POST',
        path: '/v1/responses',
        requestKind: 'json',
        stream: false,
        jobMode: false,
        rawMode: true,
        forcedChannelId: 77,
        rawJsonText: JSON.stringify({
          model: 'gpt-4o-mini',
          include: ['reasoning.encrypted_content'],
          metadata: { source: 'playground' },
          custom_field: 'keep-me',
        }),
      },
    });

    expect(response.statusCode).toBe(200);
    const [url, requestInit] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toMatch(/\/v1\/responses$/);
    expect(requestInit.headers).toMatchObject({
      'x-metapi-tester-request': '1',
      'x-metapi-tester-forced-channel-id': '77',
    });
    expect(JSON.parse(String(requestInit.body))).toEqual({
      model: 'gpt-4o-mini',
      include: ['reasoning.encrypted_content'],
      metadata: { source: 'playground' },
      custom_field: 'keep-me',
      stream: false,
    });
  });

  it('translates legacy claude chat tests through the compatibility wrapper', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      type: 'message',
      content: [{ type: 'text', text: 'pong' }],
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/test/chat',
      payload: {
        model: 'claude-3-7-sonnet',
        targetFormat: 'claude',
        forcedChannelId: 55,
        messages: [
          { role: 'system', content: 'be concise' },
          { role: 'user', content: 'ping' },
        ],
      },
    });

    expect(response.statusCode).toBe(200);
    const [url, requestInit] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toMatch(/\/v1\/messages$/);
    expect(requestInit.headers).toMatchObject({
      'x-metapi-tester-request': '1',
      'x-metapi-tester-forced-channel-id': '55',
    });
    expect(JSON.parse(String(requestInit.body))).toEqual({
      model: 'claude-3-7-sonnet',
      stream: false,
      max_tokens: 4096,
      system: 'be concise',
      messages: [
        { role: 'user', content: 'ping' },
      ],
    });
  });

  it('accepts stream=true when creating proxy jobs and stores a pending job', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy/jobs',
      payload: {
        method: 'POST',
        path: '/v1/chat/completions',
        requestKind: 'json',
        stream: true,
        jobMode: true,
        rawMode: false,
        jsonBody: { model: 'gpt-4o-mini', messages: [{ role: 'user', content: 'ping' }] },
      },
    });

    expect(response.statusCode).toBe(202);
    expect(response.json()).toMatchObject({
      status: 'pending',
    });
  });

  it('allows multipart proxy uploads to /v1/files', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'file_123',
      object: 'file',
      bytes: 8,
      filename: 'notes.md',
      purpose: 'assistants',
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy',
      payload: {
        method: 'POST',
        path: '/v1/files',
        requestKind: 'multipart',
        stream: false,
        jobMode: false,
        rawMode: false,
        multipartFields: {
          purpose: 'assistants',
        },
        multipartFiles: [
          {
            field: 'file',
            name: 'notes.md',
            mimeType: 'text/markdown',
            dataUrl: 'data:text/markdown;base64,IyBoZWxsbw==',
          },
        ],
      },
    });

    expect(response.statusCode).toBe(200);
    const [url, requestInit] = fetchMock.mock.calls[0] as [string, RequestInit & { body?: { constructor?: { name?: string } } }];
    expect(url).toMatch(/\/v1\/files$/);
    expect(requestInit.body?.constructor?.name).toBe('FormData');
  });

  it('decodes zstd-compressed buffered proxy test responses', async () => {
    const payload = JSON.stringify({
      choices: [
        {
          message: {
            content: '你好，来自压缩响应',
          },
        },
      ],
    });
    fetchMock.mockResolvedValue(new Response(zstdCompressSync(Buffer.from(payload)), {
      status: 200,
      headers: {
        'content-encoding': 'zstd',
        'content-type': 'application/json; charset=utf-8',
      },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy',
      payload: {
        method: 'POST',
        path: '/v1/chat/completions',
        requestKind: 'json',
        stream: false,
        jobMode: false,
        rawMode: false,
        jsonBody: {
          model: 'gpt-4o-mini',
          messages: [{ role: 'user', content: 'ping' }],
        },
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      choices: [
        {
          message: {
            content: '你好，来自压缩响应',
          },
        },
      ],
    });
  });

  it('decodes zstd-compressed non-SSE stream fallback responses', async () => {
    const payload = JSON.stringify({
      choices: [
        {
          message: {
            content: '你好，来自流式回退',
          },
        },
      ],
    });
    fetchMock.mockResolvedValue(new Response(zstdCompressSync(Buffer.from(payload)), {
      status: 200,
      headers: {
        'content-encoding': 'zstd',
        'content-type': 'application/json; charset=utf-8',
      },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy/stream',
      payload: {
        method: 'POST',
        path: '/v1/chat/completions',
        requestKind: 'json',
        stream: true,
        jobMode: false,
        rawMode: false,
        jsonBody: {
          model: 'gpt-4o-mini',
          messages: [{ role: 'user', content: 'ping' }],
        },
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('text/event-stream');
    expect(response.payload).toBe(`data: ${payload}\n\ndata: [DONE]\n\n`);
  });

  it('encodes multiline non-SSE stream fallback responses as valid SSE', async () => {
    const payload = 'line one\nline two\n';
    fetchMock.mockResolvedValue(new Response(payload, {
      status: 200,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
      },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy/stream',
      payload: {
        method: 'POST',
        path: '/v1/chat/completions',
        requestKind: 'json',
        stream: true,
        jobMode: false,
        rawMode: false,
        jsonBody: {
          model: 'gpt-4o-mini',
          messages: [{ role: 'user', content: 'ping' }],
        },
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('text/event-stream');
    expect(response.payload).toBe('data: line one\ndata: line two\ndata: \n\ndata: [DONE]\n\n');
  });

  it.each([true, false])('操练场开始转发前客户端已断开时不再发送回环请求，流式 %s', async (stream) => {
    const { sendStreamingEnvelope, sendBufferedEnvelope, validateProxyEnvelope } = await import('../../services/proxyTestService.js');
    const waiting = Promise.withResolvers<void>();
    const finished = Promise.withResolvers<void>();
    const server = Fastify({ forceCloseConnections: true });
    server.post('/test', async (request, reply) => {
      const envelope = validateProxyEnvelope({ path: '/v1beta/models/test:streamGenerateContent', jsonBody: {} }, reply)!;
      const closed = once(reply.raw, 'close');
      waiting.resolve();
      await closed;
      try {
        if (stream) await sendStreamingEnvelope(envelope, request, reply);
        else await sendBufferedEnvelope(envelope, reply, false, request);
      } finally {
        finished.resolve();
      }
    });
    fetchMock.mockResolvedValue(Response.json({}));
    const controller = new AbortController();
    try {
      const address = await server.listen({ host: '127.0.0.1', port: 0 });
      const client = fetch(address + '/test', { method: 'POST', signal: controller.signal });
      await waiting.promise;
      controller.abort();
      await expect(client).rejects.toMatchObject({ name: 'AbortError' });
      await finished.promise;
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      await server.close();
    }
  });

  it('cancels and releases SSE readers when stream forwarding fails', async () => {
    const cancel = vi.fn().mockResolvedValue(undefined);
    const releaseLock = vi.fn();
    const read = vi.fn().mockRejectedValue(new Error('boom'));
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({
        'content-type': 'text/event-stream; charset=utf-8',
      }),
      body: {
        getReader: () => ({
          closed: Promise.resolve(),
          read,
          cancel,
          releaseLock,
        }),
      },
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/test/proxy/stream',
      payload: {
        method: 'POST',
        path: '/v1/chat/completions',
        requestKind: 'json',
        stream: true,
        jobMode: false,
        rawMode: false,
        jsonBody: {
          model: 'gpt-4o-mini',
          messages: [{ role: 'user', content: 'ping' }],
        },
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('text/event-stream');
    expect(response.payload).toContain('event: error');
    expect(response.payload).toContain('"message":"boom"');
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(releaseLock).toHaveBeenCalledTimes(1);
  });
});
