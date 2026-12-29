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

function installPendingBody(status = 200) {
  let bodyController: ReadableStreamDefaultController<Uint8Array>;
  const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
    const body = new ReadableStream<Uint8Array>({ start(controller) { bodyController = controller; } });
    init?.signal?.addEventListener('abort', () => bodyController.error(new DOMException('Aborted', 'AbortError')), { once: true });
    return new Response(body, { status });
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
    const bytes = new TextEncoder().encode('data: {"choices":[{"delta":{"content":"你好"}}]}\r\n\r\ndata: {"usage":{"total_tokens":2}}\r\n\r\ndata: [DONE]\r\n\r\n');
    const body = new ReadableStream<Uint8Array>({ start(controller) { for (const byte of bytes) controller.enqueue(Uint8Array.of(byte)); controller.close(); } });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { headers: { 'content-type': 'text/event-stream' } })));
    const received: unknown[] = [];
    await api.consumeProxyTestEvents({ method: 'POST', path: '/v1/chat/completions', requestKind: 'json', stream: true }, { signal: new AbortController().signal, onEvent: (event) => received.push(event) });
    expect(received).toEqual([{ choices: [{ delta: { content: '你好' } }] }, { usage: { total_tokens: 2 } }]);
    expect(body.locked).toBe(false);
  });

  it('preserves the legacy stream header deadline while V2 event streams can wait for cancellation', async () => {
    installPendingFetch();
    const envelope: ProxyTestRequestEnvelope = { method: 'POST', path: '/v1/chat/completions', requestKind: 'json' };
    const controller = new AbortController();
    const legacy = api.proxyTestStream(envelope).catch((error: Error) => error);
    const v2 = api.consumeProxyTestEvents(envelope, { signal: controller.signal, onEvent: vi.fn() })
      .catch((error: Error) => error);

    await vi.advanceTimersByTimeAsync(30_000);
    await expect(legacy).resolves.toMatchObject({ name: 'TimeoutError' });
    controller.abort();
    await expect(v2).resolves.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('reports the server error when a playground stream returns an HTTP error before any event', async () => {
    const onEvent = vi.fn();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ message: '模型不可用' }, { status: 503 })));
    await expect(api.consumeProxyTestEvents(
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
    const promise = api.proxyTest(payload);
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

    const promise = api.proxyTest(payload).catch((error: Error) => error);

    await vi.advanceTimersByTimeAsync(30_000);
    await expect(promise).resolves.toMatchObject({ message: '请求超时（30s）' });
  });

  it.each([200, 500])('bounds the entire %s dashboard response body and allows the next request', async (status) => {
    const { fetchMock } = installPendingBody(status);
    const result = api.getDashboardSnapshot().catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(30_000);
    await expect(result).resolves.toMatchObject({ message: '请求超时（30s）' });
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    fetchMock.mockResolvedValueOnce(Response.json({ generatedAt: 'fresh' }));
    await expect(api.getDashboardSnapshot()).resolves.toMatchObject({ generatedAt: 'fresh' });
  });

  it('preserves explicit OAuth exclusion on fresh and cached account reads', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => Response.json({ accounts: [] }));
    vi.stubGlobal('fetch', fetchMock);
    await api.getAccountsSnapshot({ includeOauth: false });
    await api.getAccountsSnapshot({ includeOauth: false, refresh: true });
    await api.getAccountsSnapshot();
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      '/api/accounts?includeOauth=false',
      '/api/accounts?refresh=1&includeOauth=false',
      '/api/accounts',
    ]);
  });

  it('normalizes missing lists in persisted account snapshots', async () => {
    const accounts = [{ id: 7 }];
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ generatedAt: 'cached', accounts }))
      .mockResolvedValueOnce(Response.json({ accounts: null, sites: [{ id: 3 }] }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(api.getAccountsSnapshot()).resolves.toEqual({ generatedAt: 'cached', accounts, sites: [] });
    await expect(api.getAccountsSnapshot()).resolves.toEqual({ accounts: [], sites: [{ id: 3 }] });
  });

  it('only uses the OAuth site scope when explicitly restoring a provider site', async () => {
    const fetchMock = vi.fn((_url: RequestInfo | URL, _init?: RequestInit) => Promise.resolve(Response.json({ success: true, id: 8 })));
    vi.stubGlobal('fetch', fetchMock);
    await api.updateManagementSite(8, { status: 'active' });
    await api.updateManagementSite(8, { status: 'active' }, {}, 'oauth');
    expect(fetchMock.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      ['/api/sites/8?view=management&scope=ordinary', 'PUT', '{"status":"active"}'],
      ['/api/sites/8?view=management&scope=oauth', 'PUT', '{"status":"active"}'],
    ]);
  });

  it('keeps ordinary site writes separate from global route model settings', async () => {
    const fetchMock = vi.fn((_url: RequestInfo | URL, _init?: RequestInit) => Promise.resolve(Response.json({})));
    vi.stubGlobal('fetch', fetchMock);
    await api.updateSite(7, { status: 'active' });
    await api.deleteSite(7, {}, 'ordinary');
    await api.batchUpdateSites({ ids: [7], action: 'disable' }, {}, 'ordinary');
    await api.updateSiteDisabledModels(7, ['demo'], {}, 'ordinary');
    await api.updateSiteDisabledModels(7, ['demo']);
    expect(fetchMock.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([
      ['/api/sites/7?scope=ordinary', 'PUT'],
      ['/api/sites/7?scope=ordinary', 'DELETE'],
      ['/api/sites/batch?scope=ordinary', 'POST'],
      ['/api/sites/7/disabled-models?scope=ordinary', 'PUT'],
      ['/api/sites/7/disabled-models', 'PUT'],
    ]);
  });

  it('requests the legacy route, token and settings contracts by default and uses explicit management views for V2', async () => {
    const fetchMock = vi.fn((_url: RequestInfo | URL, _init?: RequestInit) => Promise.resolve(Response.json({})));
    vi.stubGlobal('fetch', fetchMock);
    const token = { accountId: 3, name: 'primary', token: 'test-token' };
    const settings = { workspaceName: 'Office' };

    await api.getRoutes();
    await api.getManagementRoutes();
    await api.getRouteChannels(7);
    await api.getManagementRouteChannels(7);
    await api.addAccountToken(token);
    await api.addManagementAccountToken(token);
    await api.updateRuntimeSettings(settings);
    await api.updateOperationsSettings(settings);

    expect(fetchMock.mock.calls.map(([url, init]) => [url, init?.method ?? 'GET', init?.body])).toEqual([
      ['/api/routes', 'GET', undefined],
      ['/api/routes?view=management', 'GET', undefined],
      ['/api/routes/7/channels', 'GET', undefined],
      ['/api/routes/7/channels?view=management', 'GET', undefined],
      ['/api/account-tokens', 'POST', JSON.stringify(token)],
      ['/api/account-tokens?view=management', 'POST', JSON.stringify(token)],
      ['/api/settings/runtime', 'PUT', JSON.stringify(settings)],
      ['/api/settings/runtime?view=management', 'PUT', JSON.stringify(settings)],
    ]);
  });

  it('keeps caller cancellation connected while reading a JSON body', async () => {
    installPendingBody();
    const controller = new AbortController();
    const result = api.getSiteCheckinPresets(controller.signal).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(1);
    controller.abort();
    await expect(result).resolves.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('waits for the server-owned model policy rebuild and reports a saved but pending change', async () => {
    const { fetchMock, close } = installPendingBody();
    const saved = api.updateRuntimeSettings({ globalAllowedModels: ['model-a'] });
    await vi.advanceTimersByTimeAsync(31_000);
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(false);
    close(JSON.stringify({
      success: false,
      persistedFields: ['globalAllowedModels'],
      application: { state: 'pending', pendingFields: ['globalAllowedModels'] },
      message: '设置已保存，部分运行应用失败；请重试应用或重启服务',
    }));
    await expect(saved).resolves.toMatchObject({ success: false, persistedFields: ['globalAllowedModels'] });
  });

  it('clears the deadline after a successful body read', async () => {
    const { fetchMock, close } = installPendingBody();
    const result = api.getDashboardSnapshot();
    await vi.advanceTimersByTimeAsync(1);
    close('{"generatedAt":"fresh"}');
    await expect(result).resolves.toMatchObject({ generatedAt: 'fresh' });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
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

  it('实时探测在收到进度后断流时不能当成成功，也不能重发探测', async () => {
    const progress = vi.fn();
    const fetchMock = vi.fn().mockResolvedValue(new Response(
      'event: start\ndata: {"modelsCount":2}\n\nevent: model\ndata: {"modelName":"first","status":"supported","latencyMs":123}\n\n',
    ));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.streamSiteProbe(7, { scope: 'all' }, progress)).rejects.toThrow('未收到测试结果');
    expect(progress).toHaveBeenLastCalledWith(1, 2, { modelName: 'first', status: 'supported', latencyMs: 123 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  const model = { modelName: 'first', status: 'supported', latencyMs: 123 };
  const frame = (event: string, data: unknown) => 'event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n';
  const start = frame('start', { modelsCount: 1 });
  const progress = frame('model', model);
  const complete = frame('complete', { success: true, details: [model] });
  it.each([
    ['结束帧缺少空行', start + progress + complete.trimEnd() + '\n'],
    ['重复结束', start + progress + complete + complete],
    ['缺少开始事件', complete],
    ['声明数量与结果不符', frame('start', { modelsCount: 2 }) + progress + complete],
    ['缺少进度', start + complete],
    ['结果与进度不符', start + progress + frame('complete', { success: true, details: [{ ...model, status: 'unsupported' }] })],
    ['汇总数量不符', start + progress + frame('complete', { success: true, probed: 2, details: [model] })],
    ['重复模型', frame('start', { modelsCount: 2 }) + progress + progress + frame('complete', { success: true, details: [model, model] })],
  ])('实时探测拒绝不完整的回执且不重发：%s', async (_name, events) => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(events));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.streamSiteProbe(7, { scope: 'all' }, vi.fn())).rejects.toThrow('未收到测试结果');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('兼容 CRLF 与并发进度乱序，按最终回执的顺序展示', async () => {
    const second = { ...model, modelName: 'second', status: 'unsupported' };
    const events = frame('start', { modelsCount: 2, modelsToProbe: ['first', 'second'] })
      + frame('model', second) + progress + frame('action', { modelName: 'second', action: 'disabled' })
      + frame('complete', { success: true, probed: 2, unsupported: 1, details: [model, second] });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(events.replaceAll('\n', '\r\n'))));
    await expect(api.streamSiteProbe(7, { scope: 'all' }, vi.fn())).resolves.toMatchObject({ details: [model, second] });
  });

  it('保留开始前返回的已知业务失败，不重发探测', async () => {
    const failure = { success: false, error: '该站点没有可用的活跃账号', details: [] };
    const fetchMock = vi.fn().mockResolvedValue(new Response(frame('complete', failure)));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.streamSiteProbe(7, { scope: 'all' }, vi.fn())).resolves.toEqual(failure);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('指定连接测试同样只保留安全原因和 HTTP 状态，不携带原始错误体', async () => {
    const secret = 'Bearer sk-synthetic-secret';
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ error: secret }, { status: 502 }))
      .mockResolvedValueOnce(Response.json({ success: true, details: [{ ...model, status: 'unsupported', reason: secret }] }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.probeSiteNow(7, { accountId: 3 })).rejects.toMatchObject({
      status: 502, message: '未收到测试结果（HTTP 502），请先核对禁用模型', payload: undefined,
    });
    const result = await api.probeSiteNow(7, { accountId: 3 });
    expect(result.details[0]?.reason).toBe('测试未通过');
    expect(JSON.stringify(result)).not.toContain(secret);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('不把探测异常中的上游原文暴露给界面', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(
      'event: error\ndata: {"message":"sensitive upstream error"}\n\n',
    )));
    await expect(api.streamSiteProbe(7, { scope: 'single' }, vi.fn())).rejects.toThrow(/^未收到测试结果，请先核对禁用模型$/);
  });

  it('停止实时探测会取消读取，迟到的消息不能继续更新界面', async () => {
    const { fetchMock } = installPendingBody();
    const controller = new AbortController();
    const progress = vi.fn();
    const result = api.streamSiteProbe(7, { scope: 'all' }, progress, { signal: controller.signal });
    await vi.advanceTimersByTimeAsync(0);
    controller.abort();
    await expect(result).rejects.toMatchObject({ name: 'AbortError' });
    expect(fetchMock.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
    expect(progress).not.toHaveBeenCalled();
  });

  it('keeps all-model site probes alive past the default 30 second timeout', async () => {
    installPendingFetch();

    let settled = false;
    const promise = api.probeSiteNow(1, { scope: 'all' });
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

    const getProxyFileContentDataUrl = (api as Record<string, any>).getProxyFileContentDataUrl;
    let settled = false;
    const handled = getProxyFileContentDataUrl?.('file-metapi-123')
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

  it('loads proxy file content as a data URL for replay hydration', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(
      new Blob([Buffer.from('PDF')], { type: 'application/pdf' }),
      {
        status: 200,
        headers: {
          'content-type': 'application/pdf',
          'content-disposition': 'inline; filename="brief.pdf"',
        },
      },
    ));
    vi.stubGlobal('fetch', fetchMock);

    const getProxyFileContentDataUrl = (api as Record<string, any>).getProxyFileContentDataUrl;
    const result = await getProxyFileContentDataUrl?.('file-metapi-123');

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/v1/files/file-metapi-123/content');
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit | undefined;
    expect(init?.method).toBe('GET');
    expect(init?.headers).toBeInstanceOf(Headers);
    expect((init?.headers as Headers).get('Authorization')).toBe('Bearer token-1');
    expect(result).toEqual({
      filename: 'brief.pdf',
      mimeType: 'application/pdf',
      data: 'data:application/pdf;base64,UERG',
    });
  });

  it('reuses the same proxy test implementations for legacy aliases', () => {
    expect(api.proxyTest).toBe(api.testProxy);
    expect(api.proxyTestStream).toBe(api.testProxyStream);
  });

  it('签到列表声明支持已解除关联的历史记录，保留空账号和不可重试状态', async () => {
    const row = {
      id: 17, accountId: null, accountName: '历史账号', siteId: 3, siteName: '保留站点', identityRevision: 1,
      status: 'failed', message: null, reward: null, createdAt: null, presetId: null, rewardKind: null,
      verificationState: null, canRetry: false,
    };
    const fetchMock = vi.fn().mockResolvedValue(Response.json({
      total: 1, limit: 30, offset: 0, items: [row], summary: { success: 0, failed: 1, skipped: 0 }, retryAccountIds: [],
    }));
    vi.stubGlobal('fetch', fetchMock);
    const response = await api.getCheckinQuery({});
    const params = new URL(fetchMock.mock.calls[0][0], 'https://demo.example.test').searchParams;
    expect(params.get('view')).toBe('query');
    expect(params.get('includeDetached')).toBe('1');
    expect(response.items).toEqual([row]);
    expect(response.retryAccountIds).toEqual([]);
  });

  it('keeps trailing request options out of query parameters and mutation payloads', async () => {
    const fetchMock = vi.fn((_url: RequestInfo | URL, _init?: RequestInit) => Promise.resolve(Response.json({ success: true, details: [] })));
    vi.stubGlobal('fetch', fetchMock);
    const options = { signal: new AbortController().signal, timeoutMs: 5000 };

    await api.getAccounts({ includeOauth: true }, options);
    await api.getDashboardSnapshot(undefined, options);
    await api.probeSiteNow(7, { scope: 'all' }, options);
    await api.rebuildRoutes(false, true, options);

    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      '/api/accounts?includeOauth=true',
      '/api/stats/dashboard?view=summary',
      '/api/sites/7/probe-now',
      '/api/routes/rebuild',
    ]);
    expect(fetchMock.mock.calls.map(([, init]) => init?.body)).toEqual([
      undefined,
      undefined,
      JSON.stringify({ scope: 'all' }),
      JSON.stringify({ refreshModels: false, wait: true }),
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
    const result = api.getAuthInfo().catch((error: Error) => error);
    persistAuthSession(localStorage, 'token-b');
    finish(Response.json({ error: 'invalid token' }, { status }));
    await expect(result).resolves.toMatchObject({ name: 'AbortError' });
    expect(getAuthToken()).toBe('token-b');
  });

  it('validates a login token without persisting it or changing an existing session', async () => {
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ masked: 'abcd****efgh' }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.validateAuthToken('candidate')).resolves.toEqual({ masked: 'abcd****efgh' });
    expect(new Headers(fetchMock.mock.calls[0][1].headers).get('Authorization')).toBe('Bearer candidate');
    expect(getAuthToken()).toBe('token-1');
  });

  it('preserves an IP rejection from login and never stores the rejected token', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: 'IP not allowed' }, { status: 403 })));
    await expect(api.validateAuthToken('rejected')).rejects.toMatchObject({ status: 403, message: 'IP not allowed' });
    expect(getAuthToken()).toBe('token-1');
  });

  it('clears the current identity for an authenticated IP rejection', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: 'IP not allowed' }, { status: 403 })));
    await expect(api.getAuthInfo()).rejects.toMatchObject({ status: 403, message: 'IP not allowed' });
    expect(getAuthToken()).toBeNull();
  });

  it('cancels a pending transport on logout even if fetch ignores its signal', async () => {
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(() => {})));
    const result = api.getAuthInfo().catch((error: Error) => error);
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
    const pending = api.getSites({ timeoutMs: 0, signal: controller.signal }).catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(120_000);
    expect(fetchMock.mock.calls[0][1]?.signal?.aborted).toBe(false);
    controller.abort();
    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('keeps file body timeout active after response headers arrive', async () => {
    installPendingBody();
    const result = api.getProxyFileContentDataUrl('file-id').catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(30_000);
    await expect(result).resolves.toMatchObject({ name: 'TimeoutError' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('switches identity only after an authoritative admin token change succeeds', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ success: true, message: 'Token 已更新' })));
    await api.changeAuthToken('token-1', 'new-token');
    expect(getAuthToken()).toBe('new-token');
  });

  it('preserves structured partial-commit errors for backup consumers', async () => {
    const payload = { success: false, message: 'preferences failed', imported: { accounts: 3 }, failedStage: 'preferences' };
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(payload, { status: 500 })));
    await expect(api.importBackup({})).rejects.toMatchObject({ name: 'ApiError', status: 500, payload });
  });

  it('cancels JSON body readers even when the mocked transport ignores abort', async () => {
    const cancel = vi.fn();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(new ReadableStream({ cancel }))));
    const controller = new AbortController();
    const pending = api.getSites({ signal: controller.signal }).catch((error: Error) => error);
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
    const pending = api.getSites({ signal: controller.signal }).catch((error: Error) => error);

    for (let index = 0; index < microtasks; index += 1) await Promise.resolve();
    controller.abort();

    await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
    expect(cancel).toHaveBeenCalledOnce();
    expect(body.locked).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('settles raw response cancellation when the upstream cancel promise never resolves', async () => {
    const cancel = vi.fn(() => new Promise<void>(() => {}));
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(new ReadableStream({ cancel }))));
    const response = await api.testChatStream({ model: 'test', messages: [] });
    const reader = response.body!.getReader();
    await reader.cancel();
    reader.releaseLock();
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
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(new ReadableStream({ cancel }))));
    const response = await api.testChatStream({ model: 'test', messages: [] });
    const content = response.text().catch((error: Error) => error);
    await vi.advanceTimersByTimeAsync(1000);
    await expect(content).resolves.toMatchObject({ name: 'AbortError' });
    expect(cancel).toHaveBeenCalledOnce();
    expect(getAuthToken()).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each(['stream', 'raw'] as const)('guards late auth failures from %s requests after token rotation', async (kind) => {
    let finish!: (response: Response) => void;
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>((resolve) => { finish = resolve; })));
    const pending = (kind === 'stream' ? api.watchTask('id') : api.testChatStream({ model: 'test', messages: [] })).catch((error: Error) => error);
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
    const failure = await api.getSites().catch((error: Error) => error);
    expect(failure).toBeInstanceOf(Error);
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
    const failure = await api.getSites().catch((error: unknown) => error);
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
    const failure = await api.getSites().catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({
      status: 401,
      message: '登录已失效，请重新登录',
    });
  });

  it('keeps AbortError name with a Chinese cancellation message instead of a network error', async () => {
    installPendingFetch();
    const controller = new AbortController();
    const pending = api.getSites({ signal: controller.signal }).catch((error: Error) => error);
    controller.abort();
    const failure = await pending;
    expect(failure).toMatchObject({ name: 'AbortError', message: '请求已取消' });
    expect(failure.message).not.toBe(NETWORK_ERROR_MESSAGE);
  });

  it('preserves login error classification for 403 IP allowlist and 401 invalid token responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn()
        .mockResolvedValueOnce(Response.json({ error: 'IP not allowed', clientIp: '203.0.113.5' }, { status: 403 }))
        .mockResolvedValueOnce(Response.json({ error: 'Invalid token' }, { status: 401 })),
    );
    const ipFailure = await api.validateAuthToken('bad-token').catch((error: unknown) => error);
    expect(ipFailure).toBeInstanceOf(ApiError);
    expect(
      resolveLoginErrorMessage((ipFailure as ApiError).status, (ipFailure as ApiError).message),
    ).toBe('当前 IP 不在管理白名单中');
    const tokenFailure = await api.validateAuthToken('bad-token').catch((error: unknown) => error);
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
