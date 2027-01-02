import { makeBatchResult } from '../shared/batchWrite.js';
import { taskFrame, taskStream } from './test-utils/taskEvents.js';
import { afterEach, beforeEach, describe, expect, expectTypeOf, it, vi } from 'vitest';
import type { TRPCClient } from '@trpc/client';
import type { AppRouter } from '../server/trpc/router.js';
import { ApiError, api, type ProxyTestRequestEnvelope } from './api.js';
import { clearAuthSession, getAuthToken, persistAuthSession } from './authSession.js';
import { NETWORK_ERROR_MESSAGE, ZOD_RESPONSE_ERROR_MESSAGE } from './domain/errorMessage.js';
import { resolveLoginErrorMessage } from './loginError.js';

function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
    removeItem(key: string) {
      store.delete(key);
    },
  };
}

function installPendingFetch() {
  const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
    const signal = init?.signal;
    if (!signal) return;
    if (signal.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true });
  }));

  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function installPendingBody(status = 200, contentType = 'application/json') {
  let bodyController: ReadableStreamDefaultController<Uint8Array>;
  const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
    const body = new ReadableStream<Uint8Array>({ start(controller) { bodyController = controller; } });
    init?.signal?.addEventListener('abort', () => bodyController.error(new DOMException('Aborted', 'AbortError')), { once: true });
    return new Response(body, { status, headers: { 'content-type': contentType } });
  });
  vi.stubGlobal('fetch', fetchMock);
  return { fetchMock, close: (text: string) => { bodyController.enqueue(new TextEncoder().encode(text)); bodyController.close(); } };
}

describe('api proxy test timeout handling', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('localStorage', createMemoryStorage());
    persistAuthSession(globalThis.localStorage as Storage, 'token-1');
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('decodes proxy stream frames across split UTF-8 and CRLF boundaries and releases the reader', async () => {
    const bytes = new TextEncoder().encode([
      'data: {"type":"event","payload":{"choices":[{"delta":{"content":"你好"}}]}}',
      'data: {"type":"event","payload":{"usage":{"total_tokens":2}}}',
      'data: {"type":"end","status":"succeeded"}', '',
    ].join('\r\n\r\n'));
    const body = new ReadableStream<Uint8Array>({ start(controller) { for (const byte of bytes) controller.enqueue(Uint8Array.of(byte)); controller.close(); } });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { headers: { 'content-type': 'text/event-stream' } })));
    const received: unknown[] = [];
    await api.playground.stream({ method: 'POST', path: '/v1/chat/completions', requestKind: 'json', stream: true }, { signal: new AbortController().signal, onEvent: (event) => received.push(event) });
    expect(received).toEqual([{ choices: [{ delta: { content: '你好' } }] }, { usage: { total_tokens: 2 } }]);
    expect(body.locked).toBe(false);
  });

  it('测试台前台流等待取消，不重发写入', async () => {
    installPendingFetch();
    const envelope: ProxyTestRequestEnvelope = { method: 'POST', path: '/v1/chat/completions', requestKind: 'json' };
    const controller = new AbortController();
    const v2 = api.playground.stream(envelope, { signal: controller.signal, onEvent: vi.fn() })
      .catch((error: Error) => error);

    await vi.advanceTimersByTimeAsync(30_000);
    expect(fetch).toHaveBeenCalledTimes(1);
    controller.abort();
    await expect(v2).resolves.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([
    ['已确认完成', 'data: {"type":"end","status":"succeeded"}\n\n', true],
    ['没有终帧', '', false],
    ['终帧未定界', 'data: {"type":"end","status":"succeeded"}', false],
    ['还有未读完的错误帧', 'data: {"type":"end","status":"succeeded"}\n\nevent: serialized-error\n', false],
  ])('前台流%s后读连接断开，不重复发送并按已收齐的事件判断', async (_, tail, complete) => {
    let source!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({ start(controller) { source = controller; } });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { headers: { 'content-type': 'text/event-stream' } })));
    const onEvent = vi.fn();
    const pending = api.playground.stream(
      { method: 'POST', path: '/v1/responses', requestKind: 'json' },
      { signal: new AbortController().signal, onEvent },
    );
    const outcome = complete ? expect(pending).resolves.toBeUndefined() : expect(pending).rejects.toThrow();
    source.enqueue(new TextEncoder().encode('data: {"type":"event","payload":{"delta":"雪"}}\n\n' + tail));
    await vi.advanceTimersByTimeAsync(0);
    expect(onEvent).toHaveBeenCalledExactlyOnceWith({ delta: '雪' });
    source.error(new TypeError('connection closed'));
    await outcome;
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(body.locked).toBe(false);
  });

  it.each([
    ['缺少终帧', 'event: return\ndata: \n\n'],
    ['未完成', 'data: {"type":"end","status":"incomplete"}\n\n'],
    ['尾帧未定界', 'data: {"type":"end","status":"succeeded"}'],
    ['收到终帧后又报错', 'data: {"type":"end","status":"succeeded"}\n\nevent: serialized-error\ndata: {"message":"private"}\n\n'],
  ])('前台流%s时保留已收到的内容并报告中断，不重新发送', async (_, tail) => {
    const onEvent = vi.fn();
    const fetchMock = vi.fn().mockResolvedValue(taskStream('data: {"type":"event","payload":{"delta":"雪"}}\n\n', tail));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.playground.stream(
      { method: 'POST', path: '/v1/responses', requestKind: 'json', jsonBody: { input: 'private-input' } },
      { signal: new AbortController().signal, onEvent },
    )).rejects.toThrow(/流式响应已中断|上游返回的内容不完整/);
    expect(onEvent).toHaveBeenCalledExactlyOnceWith({ delta: '雪' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/trpc/playground.stream');
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'POST', redirect: 'error', body: expect.stringContaining('private-input') });
  });

  it.each([
    ['断线', () => Promise.reject(new TypeError('network'))],
    ['服务错误', () => Response.json({ error: { message: 'server' } }, { status: 502 })],
    ['缺失所有权凭证', () => Response.json({ result: { data: { snapshot: {} } } })],
  ])('创建临时作业%s时明确告知结果未确认，不能补发', async (_, response) => {
    const send = vi.fn(async () => response());
    vi.stubGlobal('fetch', send);
    await expect(api.playground.start({ path: '/v1/images/generations', method: 'POST', requestKind: 'json', jobMode: true }))
      .rejects.toThrow('测试任务可能已提交，请先核对调用日志，勿重复发送');
    expect(send).toHaveBeenCalledOnce();
  });

  it('创建临时作业前的明确拒绝保留具体提示', async () => {
    const send = vi.fn().mockResolvedValue(Response.json({
      error: { message: '请求参数无效', data: { code: 'BAD_REQUEST', httpStatus: 400 } },
    }, { status: 400 }));
    vi.stubGlobal('fetch', send);
    await expect(api.playground.start({ path: '/unknown', method: 'POST', requestKind: 'json', jobMode: true })).rejects.toMatchObject({
      status: 400, message: '请求参数无效',
    });
    expect(send).toHaveBeenCalledOnce();
  });

  it('临时作业断线只重订阅，旧版本不覆盖终态，活跃时不查详情', async () => {
    const at = '2026-01-01T00:00:00.000Z';
    const jobId = '621f4552-f125-4d4e-8757-4f89153022a7';
    const snapshot = { jobId, status: 'pending' as const, revision: 1, createdAt: at, updatedAt: at, expiresAt: at };
    const terminal = { ...snapshot, status: 'succeeded', revision: 2 };
    const frame = (data: unknown) => 'data: ' + JSON.stringify(data) + '\n\n';
    const fetchMock = vi.fn().mockResolvedValueOnce(taskStream(frame(snapshot)))
      .mockResolvedValueOnce(taskStream(frame(snapshot), frame(terminal), frame(snapshot)));
    vi.stubGlobal('fetch', fetchMock);
    const pending = api.playground.watch(snapshot, new AbortController().signal);
    await vi.advanceTimersByTimeAsync(500);
    await expect(pending).resolves.toEqual(terminal);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    for (const [path, init] of fetchMock.mock.calls) {
      expect(path).toBe('/api/trpc/playground.watch?input=' + encodeURIComponent(JSON.stringify({ jobId, afterRevision: 1 })));
      expect(init.method).toBe('GET');
    }
    expect(vi.getTimerCount()).toBe(0);
  });

  it('reports the server error when a playground stream returns an HTTP error before any event', async () => {
    const onEvent = vi.fn();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ message: '模型不可用' }, { status: 503 })));
    await expect(api.playground.stream(
      { method: 'POST', path: '/v1/chat/completions', requestKind: 'json' },
      { signal: new AbortController().signal, onEvent },
    )).rejects.toMatchObject({ status: 503, message: '模型不可用' });
    expect(onEvent).not.toHaveBeenCalled();
  });

  it('keeps image generation proxy tests alive past the default 30 second timeout', async () => {
    installPendingFetch();

    const payload: ProxyTestRequestEnvelope = {
      method: 'POST',
      path: '/v1/images/generations',
      requestKind: 'json',
      jsonBody: {
        model: 'gemini-imagen',
        prompt: 'banana cat',
      },
    };

    let settled = false;
    const promise = api.playground.run(payload);
    const handled = promise
      .then(() => ({ ok: true as const }))
      .catch((error: Error) => ({ ok: false as const, error }))
      .finally(() => {
        settled = true;
      });

    await vi.advanceTimersByTimeAsync(30_000);
    expect(settled).toBe(false);

    await vi.advanceTimersByTimeAsync(120_000);
    const result = await handled;
    expect(result.ok).toBe(false);
    if (result.ok) {
      throw new Error('Expected image generation proxy test to time out');
    }
    expect(result.error.message).toBe('请求超时（150s）');
  });

  it('still uses the default 30 second timeout for generic proxy tests', async () => {
    installPendingFetch();

    const payload: ProxyTestRequestEnvelope = {
      method: 'POST',
      path: '/v1/embeddings',
      requestKind: 'json',
      jsonBody: {
        model: 'text-embedding-3-small',
        input: 'hello',
      },
    };

    const promise = api.playground.run(payload).catch((error: Error) => error);

    await vi.advanceTimersByTimeAsync(30_000);
    await expect(promise).resolves.toMatchObject({ message: '请求超时（30s）' });
  });

  it('批量已读去重分批，回执与本批 ID 不符时不重发也不继续写入', async () => {
    const sent: number[][] = [];
    vi.stubGlobal('fetch', vi.fn(async (_url, init) => {
      const { ids }: { ids: number[] } = JSON.parse(init.body);
      sent.push(ids);
      const items = (sent.length === 1 ? ids : sent[0]!).map(id => ({ id, status: 'marked' }));
      return Response.json({ result: { data: { items, affected: items.length, globalUnread: 1 } } });
    }));
    const ids = Array.from({ length: 1001 }, (_, index) => index + 1);
    await expect(api.markRecordsRead('events', [1, ...ids])).rejects.toThrow();
    expect(sent).toEqual([ids.slice(0, 500), ids.slice(500, 1000)]);
  });

  it.each([200, 500])('bounds the entire %s dashboard response body and allows the next request', async (status) => {
    const { fetchMock } = installPendingBody(status);
    const result = api.getResourceCounts().catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(30_000);
    await expect(result).resolves.toMatchObject({ message: '请求超时（30s）' });
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    fetchMock.mockResolvedValueOnce(Response.json({ result: { data: { sites: 1, models: 2, routes: 3 } } }));
    await expect(api.getResourceCounts()).resolves.toMatchObject({ sites: 1 });
  });

  it('preserves explicit OAuth exclusion on fresh and cached account reads', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => Response.json({ generatedAt: "now", accounts: [], sites: [] }));
    vi.stubGlobal('fetch', fetchMock);
    await api.listAccounts({ includeOauth: false });
    await api.listAccounts({ includeOauth: false, refresh: true });
    await api.listAccounts();
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      '/api/accounts?includeOauth=false',
      '/api/accounts?includeOauth=false&refresh=true',
      '/api/accounts',
    ]);
  });

  it('rejects missing lists in account snapshots', async () => {
    const accounts = [{ id: 7 }];
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ generatedAt: 'cached', accounts }))
      .mockResolvedValueOnce(Response.json({ accounts: null, sites: [{ id: 3 }] }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(api.listAccounts()).rejects.toThrow();
    await expect(api.listAccounts()).rejects.toThrow();
  });

  it('浏览器把 204 暴露为空流时确认 OAuth 删除，正文异常时仍不确认', async () => {
    const browserResponse = (text: string) => {
      const response = new Response(text);
      Object.defineProperty(response, 'status', { value: 204 });
      return response;
    };
    const fetchMock = vi.fn().mockResolvedValueOnce(browserResponse('')).mockResolvedValueOnce(browserResponse('unexpected'));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.deleteOAuthConnection(7, 3)).resolves.toEqual({ status: 'deleted' });
    await expect(api.deleteOAuthConnection(8, 4)).rejects.toThrow(ZOD_RESPONSE_ERROR_MESSAGE);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('only uses the OAuth site scope when explicitly restoring a provider site', async () => {
    const fetchMock = vi.fn((_url: RequestInfo | URL, _init?: RequestInit) => Promise.resolve(Response.json({ status: 'active', id: 8 })));
    vi.stubGlobal('fetch', fetchMock);
    await api.patchSite(8, { scope: 'ordinary', status: 'active' });
    await api.patchSite(8, { scope: 'oauth', status: 'active' });
    expect(fetchMock.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      ['/api/sites/8', 'PATCH', '{"scope":"ordinary","status":"active"}'],
      ['/api/sites/8', 'PATCH', '{"scope":"oauth","status":"active"}'],
    ]);
  });

  it('keeps ordinary site writes separate from global route model settings', async () => {
    const models = { siteId: 7, models: ['demo'] };
    const item = { id: 7, write: 'updated', sync: 'notRequired' } as const;
    const rpc = (data: unknown) => Response.json({ result: { data } });
    const fetchMock = vi.fn().mockResolvedValueOnce(rpc(item)).mockResolvedValueOnce(rpc(makeBatchResult([7], [item])))
      .mockResolvedValueOnce(rpc(models)).mockResolvedValueOnce(rpc(models));
    vi.stubGlobal('fetch', fetchMock);
    await api.sites.remove(7);
    await api.sites.batch([7], 'disable');
    await api.sites.replaceDisabledModels(7, ['demo'], {}, 'ordinary');
    await api.sites.replaceDisabledModels(7, ['demo']);
    expect(fetchMock.mock.calls.map(([url, init]) => [url, init.method, JSON.parse(init.body)])).toEqual([
      ['/api/trpc/sites.remove', 'POST', { id: 7 }],
      ['/api/trpc/sites.batch', 'POST', { ids: [7], action: 'disable', scope: 'ordinary' }],
      ['/api/trpc/sites.replaceDisabledModels', 'POST', { ...models, scope: 'ordinary' }],
      ['/api/trpc/sites.replaceDisabledModels', 'POST', { ...models, scope: 'all' }],
    ]);
  });

  it('站点创建回执不确定时提示核对，不重复创建', async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(Response.json({ id: 7 }, { status: 201 }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.createSite({ name: '测试', url: 'https://example.test' })).rejects.toThrow('刷新站点列表核对');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('批量站点操作中断时保留已确认的首批，不发送后续批次', async () => {
    const ids = Array.from({ length: 1001 }, (_, i) => i + 1);
    const first = ids.slice(0, 500);
    const data = makeBatchResult(first, first.map(id => ({ id, write: 'updated', sync: 'notRequired' })));
    const fetchMock = vi.fn().mockResolvedValueOnce(Response.json({ result: { data } })).mockRejectedValueOnce(new Error());
    vi.stubGlobal('fetch', fetchMock);
    const results = await api.sites.batch(ids, 'delete');
    expect(results.slice(0, 500)).toEqual(data.items);
    expect(results.slice(500).every(item => item.write === 'failed' && item.reason === '服务端未确认完成')).toBe(true);
    expect(results).toHaveLength(1001);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('keeps caller cancellation connected while reading a JSON body', async () => {
    installPendingBody();
    const controller = new AbortController();
    const result = api.listCheckinPresets(controller.signal).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(1);
    controller.abort();
    await expect(result).resolves.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('凭据读取只向管理端发送一次带身份的 POST，切换会话后中止未读完的响应', async () => {
    const { fetchMock } = installPendingBody();
    const target = { id: 12, expectedRevision: 3, accountId: 4, expectedIdentityRevision: 5 };
    const pending = api.accountTokens.readSecret(target).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(1);
    const [url, request] = fetchMock.mock.calls[0]!;
    expect(url).toBe('/api/trpc/accountTokens.readSecret');
    expect(request).toMatchObject({ method: 'POST', cache: 'no-store', redirect: 'error' });
    expect(JSON.parse(String(request?.body))).toEqual(target);
    expect(new Headers(request?.headers).get('Authorization')).toBe('Bearer token-1');
    persistAuthSession(undefined, 'token-2');
    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(request?.signal?.aborted).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('不返回其他密钥的明文，批量回执缺项和写入断线都不能重发或转述原文', async () => {
    const marker = 'sk-synthetic-must-stay-private';
    const response = (data: unknown) => Response.json({ result: { data } });
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(response({ id: 8, value: marker }))
      .mockResolvedValueOnce(response({ outcomes: [{ id: 1, status: 'updated' }] }))
      .mockRejectedValueOnce(new Error(marker));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.downstreamKeys.readSecret(7)).rejects.toThrow(ZOD_RESPONSE_ERROR_MESSAGE);
    const unknownResult = { status: 502, payload: { reason: 'unconfirmed' }, message: '未能确认操作结果，请先核对，勿重复提交' };
    await expect(api.downstreamKeys.batch({ ids: [1, 2], action: 'resetUsage' })).rejects.toMatchObject(unknownResult);
    await expect(api.downstreamKeys.create({ name: '本地测试', key: marker })).rejects.toMatchObject(unknownResult);
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      '/api/trpc/downstreamKeys.readSecret', '/api/trpc/downstreamKeys.batch', '/api/trpc/downstreamKeys.create',
    ]);
  });

  it('waits for the server-owned model policy rebuild and reports a saved but pending change', async () => {
    const { fetchMock, close } = installPendingBody();
    const saved = api.settings.save({ globalAllowedModels: ['model-a'] });
    await vi.advanceTimersByTimeAsync(31_000);
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(false);
    close(JSON.stringify({ result: { data: {
      success: false,
      persistedFields: ['globalAllowedModels'],
      application: { state: 'pending', pendingFields: ['globalAllowedModels'], appliedFields: [], restartRequired: true },
      message: '设置已保存，部分运行应用失败；请重试应用或重启服务',
    } } }));
    expect(fetchMock.mock.calls[0][0]).toBe('/api/trpc/settings.save');
    await expect(saved).resolves.toMatchObject({ success: false, persistedFields: ['globalAllowedModels'] });
  });

  it('clears the deadline after a successful body read', async () => {
    const { fetchMock, close } = installPendingBody();
    const result = api.getResourceCounts();
    await vi.advanceTimersByTimeAsync(1);
    close('{"result":{"data":{"sites":1,"models":2,"routes":3}}}');
    await expect(result).resolves.toMatchObject({ sites: 1 });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('OAuth 连接正常时只等事件，断流只读核对一次并按版本重连，不接收其他授权的结果', async () => {
    const sessionId = crypto.randomUUID();
    const now = new Date().toISOString();
    const session = { sessionId, provider: 'codex', revision: 2, createdAt: now, updatedAt: now, expiresAt: now, status: 'pending' };
    const success = { ...session, status: 'success', revision: 3, accountId: 7, siteId: 1, identityRevision: 8 };
    const frame = (value: unknown) => 'data: ' + JSON.stringify({ type: 'snapshot', session: value }) + '\n\n';
    const stream = (body: string) => new Response(body, { headers: { 'content-type': 'text/event-stream' } });
    const send = vi.fn()
      .mockResolvedValueOnce(stream(frame(session)))
      .mockResolvedValueOnce(Response.json(session))
      .mockResolvedValueOnce(stream(frame({ ...success, sessionId: crypto.randomUUID(), accountId: 8 }) + frame(success)));
    vi.stubGlobal('fetch', send);
    const pending = api.watchOAuthSession(sessionId);
    await vi.advanceTimersByTimeAsync(501);
    await expect(pending).resolves.toEqual(success);
    expect(send).toHaveBeenCalledTimes(3);
    for (const [url, init] of send.mock.calls) {
      expect(init.method).toBe('GET');
      expect(init.headers.get('authorization')).toBe('Bearer token-1');
      expect(url).not.toMatch(/token-1|state|callback/);
    }
    expect(send.mock.calls[1][0]).toBe('/api/oauth/sessions/' + sessionId);
    const retry = new URL(send.mock.calls[2][0], 'http://localhost');
    expect(retry.pathname).toBe('/api/trpc/oauth.watch');
    expect(JSON.parse(retry.searchParams.get('input')!)).toEqual({ sessionId, afterRevision: 2 });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('OAuth 连续断流且回读失败时只重试读取当前会话，耗尽后提示核对', async () => {
    const sessionId = crypto.randomUUID();
    const read = '/api/oauth/sessions/' + sessionId;
    const watch = '/api/trpc/oauth.watch';
    const send = vi.fn().mockImplementation(async (url: string) => url === read
      ? Response.json({}, { status: 503 })
      : new Response('event: return\ndata: null\n\n', { headers: { 'content-type': 'text/event-stream' } }));
    vi.stubGlobal('fetch', send);
    const pending = api.watchOAuthSession(sessionId).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(60_000);
    await expect(pending).resolves.toMatchObject({ message: '无法确认授权结果，请先刷新连接列表核对' });
    const paths = send.mock.calls.map(([url, init]) => {
      expect(init.method).toBe('GET');
      const { pathname, searchParams } = new URL(url, 'http://localhost');
      if (pathname === watch) expect(JSON.parse(searchParams.get('input')!)).toEqual({ sessionId, afterRevision: 0 });
      return pathname;
    });
    expect(paths).toEqual([watch, read, watch, read, watch, read, watch]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([401, 403])('OAuth 订阅收到 %s 时立即退出，不再回读或重连', async (httpStatus) => {
    const denied = 'event: serialized-error\ndata: ' + JSON.stringify({ data: { httpStatus } }) + '\n\n';
    const send = vi.fn().mockResolvedValue(new Response(denied, { headers: { 'content-type': 'text/event-stream' } }));
    vi.stubGlobal('fetch', send);
    await expect(api.watchOAuthSession(crypto.randomUUID())).rejects.toMatchObject({ name: 'AbortError' });
    expect(getAuthToken()).toBeNull();
    expect(send).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('准备好后只提示一次保存，继续监听同一条流直到确认', async () => {
    const sessionId = crypto.randomUUID();
    const now = new Date().toISOString();
    const prepared = { sessionId, provider: 'codex', revision: 2, createdAt: now, updatedAt: now, expiresAt: now, status: 'prepared' };
    const success = { ...prepared, status: 'success', revision: 3, accountId: 7, siteId: 1, identityRevision: 8 };
    const body = [prepared, prepared, success].map(session =>
      'data: ' + JSON.stringify({ type: 'snapshot', session }) + '\n\n').join('');
    const send = vi.fn().mockResolvedValue(new Response(body, { headers: { 'content-type': 'text/event-stream' } }));
    vi.stubGlobal('fetch', send);
    const onPrepared = vi.fn();
    await expect(api.watchOAuthSession(sessionId, { onPrepared })).resolves.toEqual(success);
    expect(onPrepared).toHaveBeenCalledExactlyOnceWith(prepared);
    expect(send).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('OAuth 等待期间不轮询，退出后取消读流且不重连', async () => {
    const { fetchMock } = installPendingBody(200, 'text/event-stream');
    const pending = api.watchOAuthSession(crypto.randomUUID()).catch(error => error);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(fetchMock).toHaveBeenCalledOnce();
    clearAuthSession();
    await vi.advanceTimersByTimeAsync(60_000);
    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('授权已过期则直接结束订阅，不重连或重放回填', async () => {
    const send = vi.fn().mockResolvedValue(new Response('data: {"type":"not_found"}\n\n', { headers: { 'content-type': 'text/event-stream' } }));
    vi.stubGlobal('fetch', send);
    await expect(api.watchOAuthSession(crypto.randomUUID())).rejects.toThrow(/服务重启.*刷新.*核对当前账号和工作区.*身份匹配且连接仍停用/);
    expect(send).toHaveBeenCalledOnce();
  });

  it('用鉴权头订阅，按版本与日志序号分别去重，断线只带两个游标重订阅', async () => {
    const initial = taskFrame('task-1', { revision: 4, status: 'running' }, ['第一行']);
    const same = taskFrame('task-1', { revision: 4, status: 'running' }, ['第一行', '第二行']);
    const older = taskFrame('task-1', { revision: 3, status: 'running' }, ['第一行']);
    const final = taskFrame('task-1', { revision: 5, result: { saved: true } }, ['保留日志'], 6);
    const bytes = new TextEncoder().encode((initial + initial + same + older + 'data: {').replaceAll('\n', '\r\n'));
    const body = new ReadableStream<Uint8Array>({
      start(controller) { for (const byte of bytes) controller.enqueue(Uint8Array.of(byte)); controller.close(); },
    });
    const send = vi.fn()
      .mockResolvedValueOnce(new Response(body, { headers: { 'content-type': 'text/event-stream' } }))
      .mockResolvedValueOnce(taskStream(final, final));
    vi.stubGlobal('fetch', send);
    const revisions: number[] = [];
    const logs: unknown[] = [];
    const pending = api.watchTask('task-1', {
      onSnapshot: task => revisions.push(task.revision),
      onLogs: (entries, gap) => logs.push([gap, entries.map(log => log.message)]),
    });
    await vi.advanceTimersByTimeAsync(501);
    await expect(pending).resolves.toMatchObject({ status: 'succeeded', result: { saved: true } });
    expect(send).toHaveBeenCalledTimes(2);
    for (const [url, options] of send.mock.calls) {
      expect(url).not.toContain('token-1');
      expect(options.method).toBe('GET');
      expect(options.headers.get('authorization')).toBe('Bearer token-1');
      expect(options.headers.get('accept')).toBe('text/event-stream');
    }
    const retry = new URL(send.mock.calls[1][0], 'http://localhost');
    expect(retry.pathname).toBe('/api/trpc/tasks.watch');
    expect(JSON.parse(retry.searchParams.get('input')!)).toEqual({ taskId: 'task-1', sinceRevision: 4, sinceLogSeq: 2 });
    expect(revisions).toEqual([4, 5]);
    expect(logs).toEqual([[false, ['第一行']], [false, ['第二行']], [true, ['保留日志']]]);
    expect(body.locked).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('心跳延长读流，收到终态立即释放读流，后续事件不再交付', async () => {
    let writer!: ReadableStreamDefaultController<Uint8Array>;
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({ start(controller) { writer = controller; }, cancel });
    const send = vi.fn().mockResolvedValue(new Response(body, { headers: { 'content-type': 'text/event-stream' } }));
    vi.stubGlobal('fetch', send);
    const onSnapshot = vi.fn();
    const pending = api.watchTask('id', { onSnapshot });
    for (let i = 0; i < 10; i++) {
      writer.enqueue(new TextEncoder().encode('event: ping\ndata: \n\n'));
      await vi.advanceTimersByTimeAsync(15_000);
    }
    writer.enqueue(new TextEncoder().encode(taskFrame('id') + taskFrame('id')));
    await expect(pending).resolves.toMatchObject({ status: 'succeeded' });
    expect(send).toHaveBeenCalledOnce();
    expect(onSnapshot).toHaveBeenCalledOnce();
    expect(cancel).toHaveBeenCalledOnce();
    expect(body.locked).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([
    'data: {"type":"not_found","taskId":"id"}\n\n',
    'event: serialized-error\ndata: {"message":"sentinel"}\n\n',
    'data: {"type":"snapshot","snapshot":{"status":"succeeded"}}\n\n',
    taskFrame('another-task'),
    'data: not-json\n\n',
  ])('缺失、异常或身份不符的任务不补成功，也不展示原始帧 %#', async (event) => {
    const send = vi.fn().mockResolvedValue(taskStream(event, taskFrame('id')));
    vi.stubGlobal('fetch', send);
    const onSnapshot = vi.fn();
    await expect(api.watchTask('id', { onSnapshot })).rejects.toThrow('暂时无法确认任务结果');
    expect(onSnapshot).not.toHaveBeenCalled();
    expect(send).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('终态缺少最后一段日志时先按连续游标补齐，不向页面提前报告成功', async () => {
    const incomplete = taskFrame('id', { firstLogSeq: 1, lastLogSeq: 2 });
    const send = vi.fn()
      .mockResolvedValueOnce(taskStream(incomplete))
      .mockResolvedValueOnce(taskStream(taskFrame('id', {}, ['准备', '切换'])));
    vi.stubGlobal('fetch', send);
    const seen: string[] = [];
    const pending = api.watchTask('id', {
      onSnapshot: task => seen.push(task.status),
      onLogs: logs => seen.push(...logs.map(log => log.message)),
    });
    await vi.advanceTimersByTimeAsync(501);
    await expect(pending).resolves.toMatchObject({ status: 'succeeded' });
    expect(seen).toEqual(['准备', '切换', 'succeeded']);
    expect(send).toHaveBeenCalledTimes(2);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('已开流后撤销授权，立即结束当前会话并停止接收后续快照', async () => {
    const denied = 'event: serialized-error\ndata: {"data":{"httpStatus":403}}\n\n';
    const send = vi.fn().mockResolvedValue(taskStream(denied, taskFrame('id')));
    vi.stubGlobal('fetch', send);
    const onSnapshot = vi.fn();
    await expect(api.watchTask('id', { onSnapshot })).rejects.toMatchObject({ name: 'AbortError' });
    expect(getAuthToken()).toBeNull();
    expect(onSnapshot).not.toHaveBeenCalled();
    expect(send).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('只有结束帧和截断帧时有限重连，不能把不完整的终态算作成功', async () => {
    const send = vi.fn().mockImplementation(() => taskStream(taskFrame('id').trimEnd()));
    send.mockResolvedValueOnce(taskStream('event: return\ndata: \n\n'));
    vi.stubGlobal('fetch', send);
    const pending = api.watchTask('id').catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(60_000);
    await expect(pending).resolves.toMatchObject({ message: expect.stringContaining('刷新核实') });
    expect(send).toHaveBeenCalledTimes(4);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('同一会话限制读流数量，退出清理排队、退避和读流', async () => {
    const cancel = vi.fn();
    const send = vi.fn().mockImplementation(async () => new Response(new ReadableStream({ cancel }), {
      headers: { 'content-type': 'text/event-stream' },
    }));
    send.mockResolvedValueOnce(taskStream());
    vi.stubGlobal('fetch', send);
    const pending = Array.from({ length: 7 }, (_, index) => api.watchTask('job-' + index).catch((error: Error) => error));
    await vi.advanceTimersByTimeAsync(1);
    expect(send).toHaveBeenCalledTimes(4);
    persistAuthSession(undefined, 'new-session');
    await expect(Promise.all(pending)).resolves.toEqual(Array.from({ length: 7 }, () => expect.objectContaining({ name: 'AbortError' })));
    expect(cancel).toHaveBeenCalledTimes(3);
    expect(send).toHaveBeenCalledTimes(4);
    expect(vi.getTimerCount()).toBe(0);
  });

  const allModels = { siteScope: 'ordinary', scope: 'all' } as const;
  const model = { modelName: 'first', status: 'supported', latencyMs: 123 };
  const frame = (event: string, data: object) => 'event: ' + event + '\ndata: ' + JSON.stringify({ type: event, ...data }) + '\n\n';
  const sse = (events: string) => new Response(events, { headers: { 'content-type': 'text/event-stream' } });
  const start = frame('start', { scope: 'all', modelsCount: 1, modelsToProbe: ['first'] });
  const pair = frame('start', { scope: 'all', modelsCount: 2, modelsToProbe: ['first', 'second'] });
  const progress = frame('model', model);
  const result = { scope: 'all', probed: 1, unsupported: 0, details: [model] };
  const complete = frame('complete', { result });

  it('实时探测在收到进度后断流时不能当成成功，也不能重发探测', async () => {
    const update = vi.fn();
    const fetchMock = vi.fn().mockResolvedValue(sse(pair + progress));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.streamSiteProbe(7, allModels, update)).rejects.toThrow('未收到测试结果');
    expect(update).toHaveBeenLastCalledWith(1, 2, model);
    expect(fetchMock).toHaveBeenCalledExactlyOnceWith('/api/sites/7/probes/stream',
      expect.objectContaining({ method: 'POST', body: JSON.stringify(allModels), redirect: 'error' }));
  });

  it.each([
    ['结束帧缺少空行', start + progress + complete.trimEnd() + '\n'],
    ['重复结束', start + progress + complete + complete],
    ['缺少开始事件', complete],
    ['声明数量与结果不符', pair + progress + complete],
    ['缺少进度', start + complete],
    ['结果与进度不符', start + progress + frame('complete', { result: { ...result, details: [{ ...model, latencyMs: 321 }] } })],
    ['汇总数量不符', start + progress + frame('complete', { result: { ...result, probed: 2 } })],
    ['重复模型', pair + progress + progress + complete],
    ['事件类型不符', start + progress + complete.replace('event: complete', 'event: model')],
  ])('实时探测拒绝不完整的回执且不重发：%s', async (_name, events) => {
    const fetchMock = vi.fn().mockResolvedValue(sse(events));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.streamSiteProbe(7, allModels, vi.fn())).rejects.toThrow('未收到测试结果');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('兼容 CRLF 与并发进度乱序，按最终回执的顺序展示', async () => {
    const second = { ...model, modelName: 'second', status: 'unsupported' };
    const events = pair + frame('model', second) + progress + frame('action', { modelName: 'second', action: 'disabled' })
      + frame('complete', { result: { scope: 'all', probed: 2, unsupported: 1, details: [model, second] } });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(sse(events.replaceAll('\n', '\r\n'))));
    await expect(api.streamSiteProbe(7, allModels, vi.fn())).resolves.toMatchObject({ details: [model, second] });
  });

  it('保留开始前返回的已知业务失败，不重发探测', async () => {
    const message = '该站点没有可用的活跃账号';
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ code: 'PROBE_UNAVAILABLE', message }, { status: 422 }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.streamSiteProbe(7, allModels, vi.fn())).rejects.toThrow(message);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('指定连接测试同样只保留安全原因和 HTTP 状态，不携带原始错误体', async () => {
    const secret = 'Bearer sk-synthetic-secret';
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ error: secret }, { status: 502 }))
      .mockResolvedValueOnce(Response.json({ scope: 'single', probed: 1, unsupported: 1, details: [{ ...model, status: 'unsupported', reason: secret }] }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.probeSite(7, { accountId: 3, scope: 'single', siteScope: 'ordinary' })).rejects.toMatchObject({
      status: 502, message: '未收到测试结果（HTTP 502），请先核对禁用模型', payload: undefined,
    });
    const result = await api.probeSite(7, { accountId: 3, scope: 'single', siteScope: 'ordinary' });
    expect(result.details[0]?.reason).toBe('测试未通过');
    expect(JSON.stringify(result)).not.toContain(secret);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('不把探测异常中的上游原文暴露给界面', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(sse(start + frame('error', { code: 'PROBE_FAILED', message: 'sensitive upstream error' }))));
    await expect(api.streamSiteProbe(7, allModels, vi.fn())).rejects.toThrow(/^未收到测试结果，请先核对禁用模型$/);
  });

  it('停止实时探测会取消读取，迟到的消息不能继续更新界面', async () => {
    const { fetchMock } = installPendingBody(200, 'text/event-stream');
    const controller = new AbortController();
    const progress = vi.fn();
    const result = api.streamSiteProbe(7, allModels, progress, { signal: controller.signal });
    await vi.advanceTimersByTimeAsync(0);
    controller.abort();
    await expect(result).rejects.toMatchObject({ name: 'AbortError' });
    expect(fetchMock.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    expect(progress).not.toHaveBeenCalled();
  });

  it('keeps all-model site probes alive past the default 30 second timeout', async () => {
    installPendingFetch();

    let settled = false;
    const promise = api.probeSite(1, allModels);
    const handled = promise
      .then(() => ({ ok: true as const }))
      .catch((error: Error) => ({ ok: false as const, error }))
      .finally(() => {
        settled = true;
      });

    await vi.advanceTimersByTimeAsync(30_000);
    expect(settled).toBe(false);

    await vi.advanceTimersByTimeAsync(90_000);
    const result = await handled;
    expect(result.ok).toBe(false);
    if (result.ok) {
      throw new Error('Expected all-model site probe to time out');
    }
    expect(result.error.message).toBe('请求超时（120s）');
  });

  it('times out replay hydration file-content fetches after 30 seconds', async () => {
    installPendingFetch();

    let settled = false;
    const handled = api.playground.file('file-metapi-123')
      .then(() => ({ ok: true as const }))
      .catch((error: Error) => ({ ok: false as const, error }))
      .finally(() => {
        settled = true;
      });

    await vi.advanceTimersByTimeAsync(30_000);
    expect(settled).toBe(true);

    const result = await handled;
    expect(result.ok).toBe(false);
    if (result.ok) {
      throw new Error('Expected replay hydration file-content fetch to time out');
    }
    expect(result.error.message).toBe('请求超时（30s）');
  });

  it('测试台通过已登录的管理接口读取文件，使用选中的下游身份', async () => {
    const file = { filename: 'brief.pdf', mimeType: 'application/pdf', data: 'data:application/pdf;base64,UERG' };
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ result: { data: { status: 'succeeded', result: file } } }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.playground.file('file-metapi-123', { downstreamKeyId: 7 })).resolves.toEqual(file);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe('/api/trpc/playground.run');
    expect(init.method).toBe('POST');
    expect(init.headers.get('Authorization')).toBe('Bearer token-1');
    expect(JSON.parse(init.body)).toEqual({
      method: 'GET', path: '/v1/files/file-metapi-123/content', requestKind: 'empty', downstreamKeyId: 7,
    });
  });

  it('签到历史只用 L01，显式包含解除关联的记录并拒绝旧投影和不一致的汇总', async () => {
    const row = {
      id: 17, accountId: null, accountName: '历史账号', siteId: 3, siteName: '保留站点', identityRevision: 1,
      status: 'failed', message: null, reward: null, createdAt: null, presetId: null, rewardKind: null,
      verificationState: null, canRetry: false, presetLabel: null, outcomeLabel: '签到失败', balanceReward: 0,
    };
    const page = {
      total: 1, limit: 30, offset: 0, items: [row], summary: { success: 0, failed: 1, skipped: 0 },
      retryTargets: [], retryLimitReached: false,
    };
    const fetchMock = vi.fn().mockResolvedValueOnce(Response.json(page));
    vi.stubGlobal('fetch', fetchMock);
    expect(await api.listCheckinLogs({ includeDetached: true })).toEqual(page);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/checkin/logs?includeDetached=true');
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'GET', cache: 'no-store', redirect: 'error' });
    for (const invalid of [
      [{ checkin_logs: row }], { ...page, total: 2 }, { ...page, items: [{ ...row, canRetry: true }] },
      { ...page, retryTargets: [7] }, { ...page, retryTargets: [{ logId: 17, accountId: 7 }] },
      { ...page, retryLimitReached: true },
    ]) {
      fetchMock.mockResolvedValueOnce(Response.json(invalid));
      await expect(api.listCheckinLogs()).rejects.toThrow();
    }
    expect(fetchMock.mock.calls[1][0]).toBe('/api/checkin/logs');
  });

  it('签到时间随系统设置保存一次，区分保存和生效', async () => {
    const input = { checkinScheduleMode: 'interval' as const, checkinIntervalHours: 6 };
    const data = {
      success: false, persistedFields: Object.keys(input), message: '已保存，待应用',
      application: { state: 'pending', pendingFields: Object.keys(input), appliedFields: [], restartRequired: true },
    };
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ result: { data } }));
    vi.stubGlobal('fetch', fetchMock);
    expect(await api.settings.save(input)).toEqual(data);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/trpc/settings.save');
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'POST', body: JSON.stringify(input), redirect: 'error' });
  });

  it('keeps trailing request options out of query parameters and mutation payloads', async () => {
    const fetchMock = vi.fn((_url: RequestInfo | URL, _init?: RequestInit) => Promise.resolve(Response.json(result)));
    vi.stubGlobal('fetch', fetchMock);
    const options = { signal: new AbortController().signal, timeoutMs: 5000 };

    fetchMock.mockResolvedValueOnce(Response.json({ generatedAt: 'now', accounts: [], sites: [] }));
    await api.listAccounts({ includeOauth: true }, options);
    fetchMock.mockResolvedValueOnce(Response.json({ result: { data: { sites: 1, models: 2, routes: 3 } } }));
    await api.getResourceCounts(options);
    await api.probeSite(7, allModels, options);
    fetchMock.mockResolvedValueOnce(Response.json({ result: { data: { taskId: 'rebuild', reused: false } } }));
    await api.routes.refreshAndRebuild(options);

    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      '/api/accounts?includeOauth=true',
      '/api/trpc/dashboard.counts',
      '/api/sites/7/probes',
      '/api/trpc/routes.refreshAndRebuild',
    ]);
    expect(fetchMock.mock.calls.map(([, init]) => init?.body)).toEqual([
      undefined,
      undefined,
      JSON.stringify(allModels),
      JSON.stringify({}),
    ]);
    for (const [, init] of fetchMock.mock.calls) {
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      expect(init).not.toHaveProperty('timeoutMs');
    }
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([401, 403])('ignores an old identity late %s without clearing the new login', async (status) => {
    let finish!: (response: Response) => void;
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>((resolve) => { finish = resolve; })));
    const result = api.credentials.info().catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(0);
    persistAuthSession(localStorage, 'token-b');
    finish(Response.json({ error: 'invalid token' }, { status }));
    await expect(result).resolves.toMatchObject({ name: 'AbortError' });
    expect(getAuthToken()).toBe('token-b');
  });

  it('validates a login token without persisting it or changing an existing session', async () => {
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ result: { data: { masked: 'abcd****efgh' } } }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.credentials.validate('candidate')).resolves.toEqual({ masked: 'abcd****efgh' });
    expect(new Headers(fetchMock.mock.calls[0][1].headers).get('Authorization')).toBe('Bearer candidate');
    expect(getAuthToken()).toBe('token-1');
  });

  it('preserves an IP rejection from login and never stores the rejected token', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: 'IP not allowed' }, { status: 403 })));
    await expect(api.credentials.validate('rejected')).rejects.toMatchObject({ status: 403, message: 'IP not allowed' });
    expect(getAuthToken()).toBe('token-1');
  });

  it('clears the current identity for an authenticated IP rejection', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: 'IP not allowed' }, { status: 403 })));
    await expect(api.credentials.info()).rejects.toMatchObject({ status: 403, message: 'IP not allowed' });
    expect(getAuthToken()).toBeNull();
  });

  it('cancels a pending transport on logout even if fetch ignores its signal', async () => {
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(() => {})));
    const result = api.credentials.info().catch((error: Error) => error);
    clearAuthSession();
    await expect(result).resolves.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('cancels the raw response body and SSE callbacks when the session ends', async () => {
    const cancelled = vi.fn();
    vi.stubGlobal('fetch', vi.fn(async () => new Response(new ReadableStream({ cancel: cancelled }), { headers: { 'content-type': 'text/event-stream' } })));
    const onLog = vi.fn();
    const pending = api.watchTask('task-1', { onLogs: onLog }).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(1);
    clearAuthSession();
    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(cancelled).toHaveBeenCalledOnce();
    expect(onLog).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('timeoutMs零关闭业务计时，但仍响应用户取消并释放所有监听', async () => {
    const fetchMock = installPendingFetch();
    const controller = new AbortController();
    const pending = api.listSites({ timeoutMs: 0, signal: controller.signal }).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(120_000);
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(false);
    controller.abort();
    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('keeps file body timeout active after response headers arrive', async () => {
    installPendingBody();
    const result = api.playground.file('file-id').catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(30_000);
    await expect(result).resolves.toMatchObject({ name: 'TimeoutError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('业务拒绝与身份过期分开，错误或无效回执不轮换身份', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ error: { message: '当前令牌不对', data: { code: 'FORBIDDEN', reason: 'OLD_TOKEN_MISMATCH' } } }, { status: 403 }))
      .mockResolvedValueOnce(Response.json({ result: { data: { success: true } } }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.credentials.rotate('test-wrong', 'new-token')).rejects.toMatchObject({ status: 403 });
    expect(getAuthToken()).toBe('token-1');
    await expect(api.credentials.rotate('token-1', 'new-token')).rejects.toThrow();
    expect(getAuthToken()).toBe('token-1');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('switches identity only after an authoritative admin token change succeeds', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ result: { data: { success: true, session: 'refresh' } } })));
    await api.credentials.rotate('token-1', 'new-token');
    expect(getAuthToken()).toBe('new-token');
  });

  it('管理员令牌已轮换但本地存储已满时，保留成功回执并结束旧会话', async () => {
    const receipt = { success: true, session: 'refresh' };
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ result: { data: receipt } }));
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(localStorage, 'setItem').mockImplementation(() => { throw new DOMException('full', 'QuotaExceededError'); });
    await expect(api.credentials.rotate('token-1', 'new-token')).resolves.toEqual(receipt);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(getAuthToken()).toBeNull();
  });

  it('备份部分提交由分段回执确认，非成功响应始终按请求失败处理', async () => {
    const partial = {
      outcome: 'partial', message: '设置段未导入', allImported: false, committedSections: ['accounts'],
      sectionResults: { accounts: 'committed', preferences: 'failed' },
      application: { state: 'applied', pendingFields: [], appliedFields: [], restartRequired: false }, warningCount: 0,
    };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ result: { data: partial } }))
      .mockResolvedValueOnce(Response.json(partial, { status: 500 }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.backup.import({})).resolves.toEqual(partial);
    await expect(api.backup.import({})).rejects.toMatchObject({ name: 'ApiError', status: 500 });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('cancels JSON body readers even when the mocked transport ignores abort', async () => {
    const cancel = vi.fn();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(new ReadableStream({ cancel }))));
    const controller = new AbortController();
    const pending = api.listSites({ signal: controller.signal }).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(1);
    controller.abort();
    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(cancel).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([1, 2, 3, 4, 5, 6])('releases response bodies when cancelled after %s response microtasks', async (microtasks) => {
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({ cancel });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body)));
    const controller = new AbortController();
    const pending = api.listSites({ signal: controller.signal }).catch((error: Error) => error);

    for (let index = 0; index < microtasks; index += 1) await Promise.resolve();
    controller.abort();

    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(cancel).toHaveBeenCalledOnce();
    expect(body.locked).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  const streamChat = (signal = new AbortController().signal) => api.playground.stream(
    { method: 'POST', path: '/v1/chat/completions', requestKind: 'json' }, { signal, onEvent: vi.fn() },
  );

  it('即使底层取消不返回也能结束前台流', async () => {
    const cancel = vi.fn(() => new Promise<void>(() => {}));
    const controller = new AbortController();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(new ReadableStream({ cancel }), {
      headers: { 'content-type': 'text/event-stream' },
    })));
    const done = streamChat(controller.signal).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(0);
    controller.abort();
    await expect(done).resolves.toMatchObject({ name: 'AbortError' });
    expect(cancel).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('stops callbacks between SSE events when an event ends the session', async () => {
    const body = taskStream(taskFrame('id', { revision: 2, status: 'running' }, ['first']), taskFrame('id', {}, ['last']));
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(body));
    const onLog = vi.fn(() => clearAuthSession());
    await expect(api.watchTask('id', { onLogs: onLog })).rejects.toMatchObject({ name: 'AbortError' });
    expect(onLog).toHaveBeenCalledOnce();
  });

  it('expires a waiting raw stream without relying on a mounted application', async () => {
    persistAuthSession(undefined, 'short-session', 1000);
    const cancel = vi.fn();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(new ReadableStream({ cancel }), {
      headers: { 'content-type': 'text/event-stream' },
    })));
    const content = streamChat().catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(1000);
    await expect(content).resolves.toMatchObject({ name: 'AbortError' });
    expect(cancel).toHaveBeenCalledOnce();
    expect(getAuthToken()).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each(['stream', 'raw'] as const)('guards late auth failures from %s requests after token rotation', async (kind) => {
    let finish!: (response: Response) => void;
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>((resolve) => { finish = resolve; })));
    const pending = (kind === 'stream' ? api.watchTask('id') : streamChat()).catch((error: Error) => error);
    persistAuthSession(undefined, 'token-b');
    finish(Response.json({ error: 'invalid token' }, { status: 401 }));
    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(getAuthToken()).toBe('token-b');
  });

  it.each([
    ['Chrome', 'Failed to fetch'],
    ['Firefox', 'NetworkError when attempting to fetch resource.'],
    ['Safari', 'Load failed'],
  ])('normalizes %s offline fetch TypeError into Chinese network guidance', async (_browser, raw) => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError(raw)));
    const failure = await api.listSites().catch((error: Error) => error);
    if (!(failure instanceof Error)) throw new Error('Expected a network error');
    expect(failure.message).toBe(NETWORK_ERROR_MESSAGE);
    expect(failure.message).not.toContain(raw);
  });

  it('maps non-JSON 502 HTML responses to a Chinese status error and retains raw HTML in payload', async () => {
    const html = '<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1></body></html>';
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(html, {
          status: 502,
          headers: { 'content-type': 'text/html; charset=utf-8' },
        }),
      ),
    );
    const failure = await api.listSites().catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({
      status: 502,
      message: '服务暂时不可用（HTTP 502），请稍后重试',
      payload: html,
    });
    expect((failure as ApiError).message).not.toContain('<html');
  });

  it('throws a Chinese 401 ApiError when no auth token is present', async () => {
    clearAuthSession();
    const failure = await api.listSites().catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({
      status: 401,
      message: '登录已失效，请重新登录',
    });
  });

  it('keeps AbortError name with a Chinese cancellation message instead of a network error', async () => {
    installPendingFetch();
    const controller = new AbortController();
    const pending = api.listSites({ signal: controller.signal }).catch((error: Error) => error);
    controller.abort();
    const failure = await pending;
    expect(failure).toMatchObject({ name: 'AbortError', message: '请求已取消' });
  });

  it('preserves login error classification for 403 IP allowlist and 401 invalid token responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn()
        .mockResolvedValueOnce(Response.json({ error: 'IP not allowed', clientIp: '203.0.113.5' }, { status: 403 }))
        .mockResolvedValueOnce(Response.json({ error: 'Invalid token' }, { status: 401 })),
    );
    const ipFailure = await api.credentials.validate('bad-token').catch((error: unknown) => error);
    expect(ipFailure).toBeInstanceOf(ApiError);
    expect(
      resolveLoginErrorMessage((ipFailure as ApiError).status, (ipFailure as ApiError).message),
    ).toBe('当前 IP 不在管理白名单中');
    const tokenFailure = await api.credentials.validate('bad-token').catch((error: unknown) => error);
    expect(tokenFailure).toBeInstanceOf(ApiError);
    expect(
      resolveLoginErrorMessage((tokenFailure as ApiError).status, (tokenFailure as ApiError).message),
    ).toBe('登录令牌无效');
  });
});

describe('routes.defaults', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('localStorage', createMemoryStorage());
    persistAuthSession(undefined, 'test-token');
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('通过统一请求层发送一次带管理认证的查询，拒绝无效枚举', async () => {
    const request = vi.fn(async (_input: RequestInfo | URL, _options?: RequestInit) =>
      Response.json({ result: { data: { preset: 'unknown' } } }));
    vi.stubGlobal('fetch', request);
    await expect(api.routes.defaults()).rejects.toThrow('服务器返回的数据格式不正确');
    expect(request).toHaveBeenCalledOnce();
    const [url, options] = request.mock.calls[0]!;
    expect(url).toBe('/api/trpc/routes.defaults');
    expect(new Headers(options?.headers).get('authorization')).toBe('Bearer test-token');
    expect(options?.signal).toBeInstanceOf(AbortSignal);
  });

  it.each([null, {}, [], { result: null }, { result: {} }].map((body) => ({ body })))(
    'HTTP 200 缺少有效的 tRPC 响应结构时提示刷新或检查版本，响应为 $body',
    async ({ body }) => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(body)));
      await expect(api.routes.defaults()).rejects.toThrow(ZOD_RESPONSE_ERROR_MESSAGE);
      expect(getAuthToken()).toBe('test-token');
    },
  );

  it('保留传输层识别的网络故障', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));
    await expect(api.routes.defaults()).rejects.toThrow(NETWORK_ERROR_MESSAGE);
  });

  it.each([401, 403])('当前会话收到 %s 时保留状态码并清除认证', async (status) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: '拒绝访问' }, { status })));
    await expect(api.routes.defaults()).rejects.toMatchObject({ name: 'ApiError', status, message: '拒绝访问' });
    expect(getAuthToken()).toBeNull();
  });

  it('业务拒绝保留错误分类和可展示文案，不清除会话或重放请求', async () => {
    const message = '请求冲突（HTTP 409），请刷新后重试';
    const payload = { error: { code: -32009, message, data: { code: 'CONFLICT', httpStatus: 409 } } };
    const fetchMock = vi.fn().mockResolvedValue(Response.json(payload, { status: 409 }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.routes.defaults()).rejects.toMatchObject({ name: 'ApiError', status: 409, message, payload });
    expect(getAuthToken()).toBe('test-token');
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('过期会话不能发起请求，排队时更换会话也不能用新身份发送', async () => {
    const request = installPendingFetch();
    persistAuthSession(undefined, 'expired', 1, 0);
    await expect(api.routes.defaults()).rejects.toMatchObject({ status: 401 });
    persistAuthSession(undefined, 'old');
    const pending = api.routes.defaults();
    persistAuthSession(undefined, 'new');
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
    expect(request).not.toHaveBeenCalled();
  });

  it('读取正文仍受超时保护，禁用超时仍可取消', async () => {
    installPendingBody();
    const timed = api.routes.defaults({ timeoutMs: 100 }).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(100);
    await expect(timed).resolves.toMatchObject({ name: 'TimeoutError' });
    const controller = new AbortController();
    const cancelled = api.routes.defaults({ timeoutMs: 0, signal: controller.signal });
    await vi.advanceTimersByTimeAsync(60_000);
    controller.abort();
    await expect(cancelled).rejects.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });
});

it('保留路由默认预设的输入和输出类型', () => {
  type Query = TRPCClient<AppRouter>['routes']['defaults']['query'];
  type Defaults = typeof api.routes.defaults;
  type Result = Awaited<ReturnType<Defaults>>;
  expectTypeOf<Awaited<ReturnType<Query>>>().toEqualTypeOf<Result>();
  expectTypeOf<{ preset: 'cost' }>().not.toMatchTypeOf<Parameters<Query>[0]>();
  expectTypeOf<Result>().toEqualTypeOf<{ preset: 'balanced' | 'cost' | 'stable' }>();
  expectTypeOf<{ preset: 'unknown' }>().not.toMatchTypeOf<Result>();
  expectTypeOf<{ preset: 'cost' }>().not.toMatchTypeOf<NonNullable<Parameters<Defaults>[0]>>();
});
