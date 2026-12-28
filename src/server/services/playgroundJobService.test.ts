import '../test-fixtures/isolatedDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { getEventListeners } from 'node:events';
import { randomUUID } from 'node:crypto';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { playgroundSnapshotSchema, stopPlaygroundExecution } from '../../shared/playgroundJobs.js';
import * as auth from './adminCredentialService.js';
import { JOB_TTL_MS } from './proxyTestService.js';
import { runForegroundPlayground } from './playgroundExecutionService.js';
import { PlaygroundJobManager } from './playgroundJobService.js';

const request = { path: '/v1/chat/completions', jsonBody: { model: 'fixture', messages: [{ content: 'private-input' }] } };
let jobs: PlaygroundJobManager;

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

beforeEach(() => {
  fetchMock.mockReset();
  jobs = new PlaygroundJobManager();
});
afterEach(() => {
  jobs.dispose();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function sse(text: string) {
  return new Response(new ReadableStream({
    start(controller) {
      for (const byte of Buffer.from(text)) controller.enqueue(Uint8Array.of(byte));
      controller.close();
    },
  }), { headers: { 'content-type': 'text/event-stream; charset=utf-8' } });
}

it('恢复作业退订只停读。重连按版本补发唯一终态，不重跑、轮询或广播结果正文', async () => {
  const pending = deferNextFetch();
  const { snapshot, ownership } = jobs.start(request);
  const { jobId } = snapshot;
  await pending.started;
  const execution = fetchMock.mock.calls[0][1].signal;
  const first = new AbortController();
  const disconnected = vi.fn();
  const cancel = vi.fn();
  jobs.subscribe({ jobId }, first.signal, disconnected);
  expect(disconnected).toHaveBeenCalledExactlyOnceWith(snapshot);
  await stopPlaygroundExecution({ kind: 'recovered', jobId }, first, cancel);
  expect(cancel).not.toHaveBeenCalled();
  expect(execution.aborted).toBe(false);
  expect(getEventListeners(first.signal, 'abort')).toHaveLength(0);

  const reader = new AbortController();
  const terminal = deferred<unknown>();
  const events = vi.fn(terminal.resolve);
  const interval = vi.spyOn(globalThis, 'setInterval');
  try {
    jobs.subscribe({ jobId, afterRevision: 1 }, reader.signal, events);
    expect(events).not.toHaveBeenCalled();
    pending.respond(Response.json({ id: 'private-result' }));
    await expect(terminal.promise).resolves.toMatchObject({ jobId, revision: 2, status: 'succeeded' });
    expect(interval).not.toHaveBeenCalled();
  } finally { interval.mockRestore(); }
  expect(events).toHaveBeenCalledTimes(1);
  expect(disconnected).toHaveBeenCalledTimes(1);
  expect(getEventListeners(reader.signal, 'abort')).toHaveLength(0);
  const last = jobs.read({ jobId });
  expect(last.result).toEqual({ id: 'private-result' });
  expect(playgroundSnapshotSchema.parse(last.snapshot)).toEqual(last.snapshot);
  expect(JSON.stringify(events.mock.calls)).not.toMatch(/private-|ownerToken/);
  expect(JSON.stringify(last)).not.toContain(ownership.ownerToken);
  const late = vi.fn();
  jobs.subscribe({ jobId }, reader.signal, late);
  jobs.subscribe({ jobId, afterRevision: 2 }, reader.signal, late);
  expect(late).toHaveBeenCalledExactlyOnceWith(last.snapshot);
  expect(getEventListeners(reader.signal, 'abort')).toHaveLength(0);
  expect(jobs.cancel({ jobId, ownerToken: ownership.ownerToken })).toEqual(last.snapshot);
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it('页面凭证只允许取消所属作业。主动停止去重，迟到的成功无法覆盖取消', async () => {
  const pending = deferNextFetch();
  const { ownership } = jobs.start(request);
  const { jobId } = ownership;
  await pending.started;
  const signal = fetchMock.mock.calls[0][1].signal;
  const cancel = vi.fn(async (input) => jobs.cancel(input));
  expect(() => jobs.cancel({ jobId })).toThrow(expect.objectContaining({ statusCode: 400 }));
  expect(() => jobs.cancel({ jobId, ownerToken: randomUUID() })).toThrow(expect.objectContaining({ statusCode: 403 }));
  expect(signal.aborted).toBe(false);
  const reader = new AbortController();
  const events = vi.fn();
  jobs.subscribe({ jobId }, reader.signal, events);
  const observer = vi.fn();
  jobs.subscribe({ jobId }, new AbortController().signal, observer);
  await stopPlaygroundExecution(ownership, reader, cancel);
  await stopPlaygroundExecution(ownership, reader, cancel);
  expect(cancel).toHaveBeenCalledTimes(1);
  expect(signal.aborted).toBe(true);
  pending.respond(Response.json({ id: 'late' }));
  await new Promise<void>((resolve) => setImmediate(resolve));
  expect(events).toHaveBeenCalledTimes(1);
  expect(observer.mock.calls.map(([event]) => [event.status, event.revision])).toEqual([['pending', 1], ['cancelled', 2]]);
  expect(jobs.read({ jobId })).toMatchObject({ snapshot: { status: 'cancelled' }, result: undefined });
});

it('观察断开和独立后台任务停止观察均不取消执行，已中止的订阅不挂监听', async () => {
  const pending = deferNextFetch();
  const { snapshot: { jobId } } = jobs.start(request);
  await pending.started;
  const reader = new AbortController();
  const cancel = vi.fn();
  const listener = vi.fn();
  const unsubscribe = jobs.subscribe({ jobId }, reader.signal, listener);
  unsubscribe();
  unsubscribe();
  await stopPlaygroundExecution({ kind: 'background', taskId: jobId }, reader, cancel);
  jobs.subscribe({ jobId }, reader.signal, listener);
  expect(cancel).not.toHaveBeenCalled();
  expect(listener).toHaveBeenCalledTimes(1);
  expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(false);
  jobs.dispose();
  expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(true);
  expect(() => jobs.read({ jobId })).toThrow(expect.objectContaining({ statusCode: 404 }));
});

it('保留期到期通知无法核实，释放执行器、监听和定时器', async () => {
  vi.useFakeTimers();
  const pending = deferNextFetch();
  const { snapshot: { jobId } } = jobs.start(request);
  await pending.started;
  const reader = new AbortController();
  const events = vi.fn();
  jobs.subscribe({ jobId }, reader.signal, events);
  await vi.advanceTimersByTimeAsync(JOB_TTL_MS);
  expect(events).toHaveBeenLastCalledWith(expect.objectContaining({ status: 'expired', revision: 2 }));
  expect(getEventListeners(reader.signal, 'abort')).toHaveLength(0);
  expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(true);
  expect(() => jobs.subscribe({ jobId }, reader.signal, events)).toThrow(expect.objectContaining({ statusCode: 404 }));
  expect(vi.getTimerCount()).toBe(0);
});

it('观察者抛错不影响其他订阅，200 错误体和中途关闭不会生成成功状态', async () => {
  for (const response of [Response.json({ error: 'private-error' }), sse('data: {"choices":[{"delta":{"content":"part"}}]}\n\n')]) {
    fetchMock.mockResolvedValueOnce(response);
    const { snapshot: { jobId } } = jobs.start(request);
    const reader = new AbortController();
    jobs.subscribe({ jobId }, reader.signal, () => { throw new Error('observer'); });
    const rejected = vi.fn(async () => { throw new Error('disconnected'); });
    jobs.subscribe({ jobId }, reader.signal, rejected);
    const finished = deferred<unknown>();
    jobs.subscribe({ jobId, afterRevision: 1 }, reader.signal, finished.resolve);
    await expect(finished.promise).resolves.toMatchObject({ status: 'failed', revision: 2, message: expect.not.stringContaining('private') });
    expect(rejected).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(jobs.read({ jobId }))).not.toContain('private');
    expect(getEventListeners(reader.signal, 'abort')).toHaveLength(0);
  }
});

it('身份切换中断等待写入的前台流和订阅，临时作业仍可在新会话恢复', async () => {
  const session = new AbortController();
  vi.spyOn(auth, 'adminSessionSignal').mockReturnValue(session.signal);
  const pending = deferNextFetch();
  const { snapshot: { jobId } } = jobs.start(request);
  await pending.started;
  const reader = new AbortController();
  const observer = vi.fn();
  jobs.subscribe({ jobId }, reader.signal, observer);
  const entered = deferred<void>();
  const response = sse(': open\n\n');
  fetchMock.mockResolvedValueOnce(response);
  const running = runForegroundPlayground({ ...request, stream: true }, reader.signal, () => {
    entered.resolve();
    return new Promise<void>(() => {});
  });
  await entered.promise;
  session.abort();
  await expect(running).rejects.toMatchObject({ name: 'AbortError' });
  expect(response.body?.locked).toBe(false);
  expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(false);
  vi.mocked(auth.adminSessionSignal).mockReturnValue(new AbortController().signal);
  const terminal = deferred<unknown>();
  jobs.subscribe({ jobId, afterRevision: 1 }, reader.signal, terminal.resolve);
  pending.respond(Response.json({ id: 'result' }));
  await expect(terminal.promise).resolves.toMatchObject({ status: 'succeeded' });
  expect(observer).toHaveBeenCalledTimes(1);
});

it('请求流式输出却收到 JSON 时，仍须有明确终态', async () => {
  const send = () => runForegroundPlayground({ ...request, stream: true }, new AbortController().signal);
  fetchMock.mockResolvedValueOnce(Response.json({ choices: [{ delta: { content: 'part' } }] }));
  await expect(send()).rejects.toMatchObject({ statusCode: 502 });
  fetchMock.mockResolvedValueOnce(Response.json({ choices: [{ finish_reason: 'stop' }] }));
  await expect(send()).resolves.toMatchObject({ status: 'succeeded' });
  expect(fetchMock).toHaveBeenCalledTimes(2);
});

it.each([
  ['/v1/chat/completions', 'data: {"choices":[{"index":0,"delta":{"content":"雪"},"finish_reason":"stop"}]}\r\n\r\n', 'succeeded'],
  ['/v1/messages', 'event: message_stop\ndata: {"type":"message_stop"}\n\n', 'succeeded'],
  ['/v1/responses', 'event: response.completed\ndata: {"response":{"status":"completed","usage":{"output_tokens":1}}}\n\n', 'succeeded'],
  ['/v1/responses', 'data: {"type":"response.incomplete","response":{"status":"incomplete"}}\n\n', 'incomplete'],
  ['/v1beta/models/demo:streamGenerateContent?alt=sse', 'data: {"candidates":[{"finishReason":"STOP"}]}\n\n', 'succeeded'],
])('前台 %s 逐字节分片保留原文和业务终态 %s', async (path, body, expected) => {
  const response = sse(body);
  fetchMock.mockResolvedValueOnce(response);
  const chunks: Uint8Array[] = [];
  const outcome = await runForegroundPlayground({ path, stream: true }, new AbortController().signal, (part) => { chunks.push(part); });
  expect(outcome).toEqual({ status: expected, result: null });
  expect(Buffer.concat(chunks).toString()).toBe(body);
  expect(response.body?.locked).toBe(false);
});

it.each([
  ['/v1/messages', 'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n'],
  ['/v1/responses', 'data: [DONE]\n\n'],
  ['/v1/chat/completions', 'data: {"choices":[{"index":0,"finish_reason":"stop"}]}\n\n'],
  ['/v1beta/models/demo:streamGenerateContent', 'data: {"candidates":[{"content":{"parts":[]}}]}\n\n'],
  ['/v1/responses', 'event: error\ndata: {"error":"private-error"}\n\n'],
])('%s 缺少完整终态或明确报错时拒绝成功', async (path, body) => {
  fetchMock.mockResolvedValueOnce(sse(body));
  await expect(runForegroundPlayground({ path, stream: true, jsonBody: { n: 2 } }, new AbortController().signal))
    .rejects.toMatchObject({ statusCode: 502, message: expect.not.stringContaining('private') });
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it('关闭前台流会取消 reader、释放锁，提前关闭不会发起请求', async () => {
  const reader = new AbortController();
  const cancel = vi.fn();
  const read = deferred<void>();
  const stream = new ReadableStream({
    start(controller) { controller.enqueue(Buffer.from(': hello\n\n')); }, cancel,
  });
  fetchMock.mockResolvedValueOnce(new Response(stream, { headers: { 'content-type': 'text/event-stream' } }));
  const running = runForegroundPlayground({ ...request, stream: true }, reader.signal, () => read.resolve());
  await read.promise;
  const abortJob = vi.fn();
  await stopPlaygroundExecution({ kind: 'foreground' }, reader, abortJob);
  await expect(running).rejects.toMatchObject({ name: 'AbortError' });
  expect(cancel).toHaveBeenCalledTimes(1);
  expect(stream.locked).toBe(false);
  expect(abortJob).not.toHaveBeenCalled();
  await expect(runForegroundPlayground(request, reader.signal)).rejects.toMatchObject({ name: 'AbortError' });
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it('旧路径、混用身份、非白名单和附加凭据在回环前拒绝', () => {
  for (const input of [
    { ...request, downstreamKeyId: 1, forcedChannelId: 1 }, { ...request, token: 'private-token' },
    { path: '/api/settings/runtime' }, { path: '/gemini/v1/models/../../../api/settings/runtime' },
    { path: '/v1beta/models/fixture:generateContent?%6bey=private' },
    { path: '/v1/files', method: 'DELETE', requestKind: 'json' },
  ]) expect(() => jobs.start(input)).toThrow(expect.objectContaining({ statusCode: 400 }));
  expect(fetchMock).not.toHaveBeenCalled();
});
