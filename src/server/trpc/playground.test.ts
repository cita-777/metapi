import '../test-fixtures/isolatedDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { randomUUID } from 'node:crypto';
import { config } from '../config.js';
import { ORIGINAL_EVENT_LIMIT } from '../proxy-core/originalStreamObserver.js';
import { responseCompressionHook } from '../middleware/responseCompression.js';
import { zstdCompressSync } from 'node:zlib';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { getKeyMock } = vi.hoisted(() => ({ getKeyMock: vi.fn() }));
vi.mock('../services/downstreamApiKeyService.js', () => ({ getDownstreamApiKeyById: getKeyMock }));

const headers = { authorization: 'Bearer test-admin', accept: 'text/event-stream', 'accept-encoding': 'br, gzip' };
const call = (name: string) => '/api/trpc/playground.' + name;
const lookup = (name: string, input: object) => call(name) + '?input=' + encodeURIComponent(JSON.stringify(input));
const request = { path: '/v1/chat/completions', method: 'POST', requestKind: 'json', jsonBody: { model: 'demo' } };

describe('测试台传输', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    const { registerAdminRpc } = await import('./index.js');
    config.authToken = 'test-admin';
    app = Fastify();
    app.addHook('onSend', responseCompressionHook);
    await app.register(registerAdminRpc);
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
      url: call('run'),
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
    expect(response.body).not.toMatch(/private|\/api\/accounts/);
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
      method: 'POST', url: call('run'),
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
    const mixed = await app.inject({ method: 'POST', url: call('run'), payload: { path: '/v1/messages', downstreamKeyId: 7, forcedChannelId: 1 } });
    expect(mixed.statusCode).toBe(400);
    getKeyMock.mockResolvedValue(null);
    const missing = await app.inject({ method: 'POST', url: call('run'), payload: { path: '/v1/messages', downstreamKeyId: 7 } });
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
      url: call('run'),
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

  it('保留原始 JSON 请求内容，拒绝空的表单', async () => {
    const body = { model: 'demo', metadata: { user: 'demo' }, include: ['reasoning.encrypted_content'] };
    fetchMock.mockResolvedValueOnce(Response.json({ output_text: 'ok' }));
    const response = await app.inject({ method: 'POST', url: call('run'), payload: {
      path: '/v1/responses', rawMode: true, rawJsonText: JSON.stringify(body),
    } });
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ ...body, stream: false });
    const empty = await app.inject({ method: 'POST', url: call('run'), payload: {
      path: '/v1/files', requestKind: 'multipart',
    } });
    expect(empty.statusCode).toBe(400);
    expect(fetchMock).toHaveBeenCalledTimes(1);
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
      url: call('run'),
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
      url: call('run'),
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
    expect(response.json().result.data.result).toEqual({
      choices: [
        {
          message: {
            content: '你好，来自压缩响应',
          },
        },
      ],
    });
  });

  it('完整的压缩 JSON 回退为一条业务事件，不能只凭 HTTP 200 宣布完成', async () => {
    const payload = { choices: [{ message: { content: '你好，来自流式回退' }, finish_reason: 'stop' }] };
    fetchMock.mockResolvedValueOnce(new Response(zstdCompressSync(Buffer.from(JSON.stringify(payload))), {
      headers: { 'content-encoding': 'zstd', 'content-type': 'application/json' },
    }));
    const stream = () => app.inject({ method: 'POST', url: call('stream'), headers, payload: { ...request, stream: true } });
    const done = await stream();
    expect(done.statusCode).toBe(200);
    expect(done.headers['content-type']).toContain('text/event-stream');
    expect(done.headers['content-encoding']).toBeUndefined();
    expect(done.body).toContain(JSON.stringify({ type: 'event', payload }));
    expect(done.body).toContain('"type":"end","status":"succeeded"');
    fetchMock.mockResolvedValueOnce(new Response('private\nbody', { headers: { 'content-type': 'text/plain' } }));
    const failed = await stream();
    expect(failed.body).toContain('event: serialized-error');
    expect(failed.body).not.toMatch(/private|"type":"end"/);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it.each([
    ['/v1/chat/completions', 'data: {"choices":[{"index":0,"delta":{"content":"雪"},"finish_reason":"stop"}]}\r\n\r\n', 'succeeded'],
    ['/v1/messages', 'event: message_stop\ndata: {"type":"message_stop"}\n\n', 'succeeded'],
    ['/v1/responses', 'event: response.incomplete\ndata: {"response":{"status":"incomplete"}}\n\n', 'incomplete'],
    ['/v1beta/models/demo:streamGenerateContent?alt=sse', 'data: {"candidates":[{"finishReason":"STOP"}]}\n\n', 'succeeded'],
    ['/v1beta/models/demo:streamGenerateContent', '[{"candidates":[{"finishReason":"STOP"}]}]', 'succeeded'],
  ])('%s 按字节拆分只产生一次业务事件和一个确认终态', async (path, text, status) => {
    fetchMock.mockResolvedValueOnce(new Response(new ReadableStream({
      start(sink) {
        for (const byte of Buffer.from(text)) sink.enqueue(Uint8Array.of(byte));
        sink.close();
      },
    }), { headers: { 'content-type': text.startsWith('[') ? 'application/json' : 'text/event-stream' } }));
    const response = await app.inject({ method: 'POST', url: call('stream'), headers, payload: { ...request, path, stream: true } });
    expect(response.body.match(/"type":"event"/g)).toHaveLength(1);
    expect(response.body.match(/"type":"end"/g)).toHaveLength(1);
    expect(response.body).toContain(JSON.stringify({ type: 'end', status }));
    if (text.includes('雪')) expect(response.body).toContain('雪');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('前台流跳过超大事件时，即使收到 message_stop 也不能报成功', async () => {
    const response = new ReadableStream({
      start(sink) {
        sink.enqueue(Buffer.from('event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"'));
        sink.enqueue(Buffer.alloc(ORIGINAL_EVENT_LIMIT, 97));
        sink.enqueue(Buffer.from('"}}\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n'));
        sink.close();
      },
    });
    fetchMock.mockResolvedValueOnce(new Response(response, { headers: { 'content-type': 'text/event-stream' } }));
    const result = await app.inject({ method: 'POST', url: call('stream'), headers, payload: { ...request, path: '/v1/messages', stream: true } });
    expect(result.body).toContain('event: serialized-error');
    expect(result.body).not.toContain('"type":"end"');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each([
    { status: 'failed', message: 'private-detail' },
    { choices: [{ index: 0, delta: { content: 'private-detail' }, finish_reason: 'error' }] },
    { response: { error: { message: 'private-detail' } } },
  ])('Chat 错误帧只报告中断，保留失败前的输出', async failure => {
    const text = [
      { choices: [{ index: 0, delta: { content: '可见输出' } }] },
      failure,
    ].map(payload => 'data: ' + JSON.stringify(payload) + '\n\n').join('');
    fetchMock.mockResolvedValueOnce(new Response(text, { headers: { 'content-type': 'text/event-stream' } }));
    const response = await app.inject({ method: 'POST', url: call('stream'), headers, payload: { ...request, stream: true } });
    expect(response.body).toContain('可见输出');
    expect(response.body).toContain('event: serialized-error');
    expect(response.body).not.toMatch(/private-detail|"type":"end"/);
  });

  it.each([
    { path: request.path, stream: false, reason: 'error' },
    { path: request.path, stream: true, reason: 'failed' },
    { path: '/v1beta/models/demo:generateContent', stream: false, reason: 'FAILED' },
    { path: '/v1beta/models/demo:generateContent', stream: true, reason: 'ERROR' },
  ])('$path 整包任一候选明确失败时不返回正文或成功回执 $reason', async ({ path, stream, reason }) => {
    fetchMock.mockResolvedValueOnce(Response.json(path === request.path
      ? { choices: [
        { index: 0, message: { content: '第一项' }, finish_reason: 'stop' },
        { index: 1, message: { content: 'private-detail' }, finish_reason: reason },
      ] }
      : { candidates: [{ finishReason: 'STOP' }, { finishReason: reason, finishMessage: 'private-detail' }] }));
    const response = await app.inject({
      method: 'POST', url: call(stream ? 'stream' : 'run'), headers, payload: { ...request, path, stream },
    });
    if (stream) expect(response.body).toContain('event: serialized-error');
    else expect(response.statusCode).toBe(502);
    expect(response.body).not.toMatch(/private-detail|succeeded|"type":"end"/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['/v1/messages', 'event: message_delta\ndata: {"delta":{"stop_reason":"error"},"message":"private-detail"}\n\ndata: {"type":"message_stop"}\n\n'],
    ['/v1beta/models/demo:streamGenerateContent', 'data: {"candidates":[{"finishReason":"FAILED","finishMessage":"private-detail"}]}\n\n'],
    ['/v1beta/models/demo:streamGenerateContent', '[{"candidates":[{"finishReason":"ERROR","finishMessage":"private-detail"}]}]'],
  ])('%s 明确失败的结束原因优先于流结束标记', async (path, text) => {
    const type = text.startsWith('[') ? 'application/json' : 'text/event-stream';
    fetchMock.mockResolvedValueOnce(new Response(text, { headers: { 'content-type': type } }));
    const response = await app.inject({
      method: 'POST', url: call('stream'), headers, payload: { ...request, path, stream: true },
    });
    expect(response.body).toContain('event: serialized-error');
    expect(response.body).not.toMatch(/private-detail|succeeded|"type":"end"/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('已收到结束帧又收到失败时不能发送成功或原始错误', async () => {
    fetchMock.mockResolvedValueOnce(new Response(
      'data: {"type":"message_stop"}\n\nevent: error\ndata: {"error":"private-detail"}\n\n',
      { headers: { 'content-type': 'text/event-stream' } },
    ));
    const response = await app.inject({ method: 'POST', url: call('stream'), headers, payload: { path: '/v1/messages', stream: true } });
    expect(response.body).toContain('event: serialized-error');
    expect(response.body).not.toMatch(/private-detail|"type":"end"|stack/);
  });

  it('只有 POST 正文能启动一次流式请求，方法覆盖不影响只读查询、其他订阅和批处理限制', async () => {
    const payload = { ...request, stream: true };
    const read = await app.inject({ method: 'GET', url: lookup('stream', payload), headers });
    // tRPC 订阅先打开 SSE，再以错误帧拒绝调用。此时从 HTTP 状态码看不出是否执行。
    const watch = await app.inject({ method: 'POST', url: call('watch'), headers, payload: { jobId: randomUUID() } });
    for (const response of [read, watch]) {
      expect(response.body).toContain('event: serialized-error');
      expect(response.body).toContain('"httpStatus":405');
      expect(response.body).not.toMatch(/"type":"end"|"status":"pending"/);
    }
    const detail = await app.inject({ method: 'POST', url: call('read'), headers, payload: { jobId: randomUUID() } });
    expect(detail.statusCode, detail.body).toBe(405);
    const batch = await app.inject({ method: 'POST', url: call('stream') + '?batch=1', headers, payload: { 0: payload } });
    expect(batch.statusCode).toBeGreaterThanOrEqual(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('创建只返回一次所有权凭证，终态可晚订阅，恢复和退订不能泄露所有权或重新执行', async () => {
    const pending = deferNextFetch();
    const created = await app.inject({ method: 'POST', url: call('start'), headers: { authorization: headers.authorization }, payload: { ...request, jobMode: true } });
    await pending.started;
    const { snapshot, ownership } = created.json().result.data;
    const { jobId, ownerToken } = ownership;
    expect(snapshot).toMatchObject({ jobId, status: 'pending', revision: 1 });
    expect(ownerToken).toBeTruthy();
    const read = () => app.inject({ method: 'GET', url: lookup('read', { jobId }) });
    expect((await read()).json().result.data).toEqual({ snapshot });
    const denied = await app.inject({ method: 'POST', url: call('cancel'), payload: { jobId, ownerToken: randomUUID() } });
    expect(denied.statusCode).toBe(403);
    expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(false);
    pending.respond(Response.json({ id: 'private-result', choices: [{ finish_reason: 'stop' }] }));
    const watch = (afterRevision: number) => app.inject({ method: 'GET', url: lookup('watch', { jobId, afterRevision }), headers });
    const done = await watch(1);
    expect(done.body).toContain('"status":"succeeded"');
    expect(done.body).not.toMatch(/private-result|ownerToken/);
    expect(done.body).not.toContain(ownerToken);
    expect((await watch(2)).body).not.toContain('jobId');
    const detail = await read();
    expect(detail.json().result.data).toMatchObject({ snapshot: { jobId, revision: 2 }, result: { id: 'private-result' } });
    expect(detail.body).not.toContain(ownerToken);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('取消仅影响凭证对应的临时作业，迟到的响应不能覆盖终态', async () => {
    const pending = deferNextFetch();
    const receipt = (await app.inject({ method: 'POST', url: call('start'), payload: request })).json().result.data;
    const { jobId, ownerToken } = receipt.ownership;
    await pending.started;
    const cancel = await app.inject({ method: 'POST', url: call('cancel'), payload: { jobId, ownerToken } });
    expect(cancel.json().result.data).toMatchObject({ jobId, status: 'cancelled', revision: 2 });
    expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(true);
    pending.respond(Response.json({ id: 'late' }));
    const detail = await app.inject({ method: 'GET', url: lookup('read', { jobId }) });
    expect(detail.json().result.data).toEqual({ snapshot: cancel.json().result.data });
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
      url: call('stream'), headers,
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
    expect(response.payload).toContain('event: serialized-error');
    expect(response.payload).not.toContain('boom');
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(releaseLock).toHaveBeenCalledTimes(1);
  });
});
