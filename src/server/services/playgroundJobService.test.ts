import '../test-fixtures/isolatedDb.js';
import { deferNextFetch, fetchMock } from '../test-fixtures/undiciMock.js';
import { getEventListeners } from 'node:events';
import { randomUUID } from 'node:crypto';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { playgroundSnapshotSchema, stopPlaygroundExecution } from '../../shared/playgroundJobs.js';
import * as auth from './adminCredentialService.js';
import { JOB_TTL_MS, openTestProxyResponse, readTestProxyResponse } from './proxyTestService.js';
import { preparePlaygroundRequest, runForegroundPlayground } from './playgroundExecutionService.js';
import { PlaygroundJobManager } from './playgroundJobService.js';

const request = { path: '/v1/chat/completions', jsonBody: { model: 'fixture', messages: [{ content: 'private-input' }] } };
let jobs: PlaygroundJobManager;

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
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

function interruptedStream(text: string, onInterrupt?: () => void) {
  const type = text.startsWith('[') ? 'application/json' : 'text/event-stream';
  return new Response(new ReadableStream({
    start(controller) { controller.enqueue(Buffer.from(text)); },
    pull(controller) {
      controller.error(new Error('private-read-error'));
      onInterrupt?.();
    },
  }, { highWaterMark: 0 }), { headers: { 'content-type': type } });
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
    pending.respond(Response.json({ id: 'private-result', choices: [{ finish_reason: 'stop' }] }));
    await expect(terminal.promise).resolves.toMatchObject({ jobId, revision: 2, status: 'succeeded' });
    expect(interval).not.toHaveBeenCalled();
  } finally { interval.mockRestore(); }
  expect(events).toHaveBeenCalledTimes(1);
  expect(disconnected).toHaveBeenCalledTimes(1);
  expect(getEventListeners(reader.signal, 'abort')).toHaveLength(0);
  const last = jobs.read({ jobId });
  expect(last.result).toEqual({ id: 'private-result', choices: [{ finish_reason: 'stop' }] });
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

it('本页作业并发停止共用一次取消结果，拒绝后仅在再次手动停止时重试', async () => {
  const ownership = { kind: 'page-owned' as const, jobId: randomUUID(), ownerToken: randomUUID() };
  const reader = new AbortController();
  const first = deferred<void>();
  const cancel = vi.fn().mockReturnValueOnce(first.promise).mockResolvedValue(undefined);
  const stop = () => stopPlaygroundExecution({ ...ownership }, reader, cancel);
  const pending = Promise.allSettled([stop(), stop()]);
  expect(reader.signal.aborted).toBe(true);
  const failure = new Error('cancel rejected');
  first.reject(failure);
  await expect(pending).resolves.toEqual([
    { status: 'rejected', reason: failure }, { status: 'rejected', reason: failure },
  ]);
  expect(cancel).toHaveBeenCalledTimes(1);
  await stop();
  await stop();
  expect(cancel).toHaveBeenCalledTimes(2);
  expect(cancel).toHaveBeenLastCalledWith({ jobId: ownership.jobId, ownerToken: ownership.ownerToken });
});

it('已停读的本页作业仍可取消，其他凭证的拒绝不清除已确认的取消结果', async () => {
  const ownership = { kind: 'page-owned' as const, jobId: randomUUID(), ownerToken: randomUUID() };
  const reader = new AbortController();
  reader.abort();
  const cancel = vi.fn(async ({ ownerToken }: { ownerToken: string }) => {
    if (ownerToken !== ownership.ownerToken) throw new Error('forbidden');
  });
  await stopPlaygroundExecution(ownership, reader, cancel);
  await expect(stopPlaygroundExecution({ ...ownership, ownerToken: randomUUID() }, reader, cancel)).rejects.toThrow('forbidden');
  await stopPlaygroundExecution(ownership, reader, cancel);
  expect(cancel).toHaveBeenCalledTimes(2);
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
  pending.respond(Response.json({ id: 'result', choices: [{ finish_reason: 'stop' }] }));
  await expect(terminal.promise).resolves.toMatchObject({ status: 'succeeded' });
  expect(observer).toHaveBeenCalledTimes(1);
});

it.each([
  ['/v1/responses', { status: 'queued', id: 'pending' }],
  ['/v1/responses', { status: 'in_progress', output: [] }],
  ['/v1/responses', { status: 'cancelled' }],
  ['/v1/chat/completions', { choices: [{ finish_reason: null }] }],
  ['/v1/messages', { type: 'message', stop_reason: null }],
  ['/v1beta/models/demo:generateContent', { candidates: [{ content: {} }] }],
] as const)('非流式 %s 未确认生成完成时保留原回执，不标记成功或重发', async (path, result) => {
  fetchMock.mockResolvedValueOnce(Response.json(result));
  const { snapshot: { jobId } } = jobs.start({ path });
  const done = deferred<unknown>();
  jobs.subscribe({ jobId, afterRevision: 1 }, new AbortController().signal, done.resolve);
  await expect(done.promise).resolves.toMatchObject({ jobId, status: 'incomplete' });
  expect(jobs.read({ jobId }).result).toEqual(result);
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it.each([
  ['/v1/responses', { status: 'completed' }],
  ['/v1/responses/compact', { object: 'response.compaction', output: [] }],
  ['/v1beta/models/demo:countTokens', { totalTokens: 12 }],
  ['/v1/videos', { id: 'video-1', status: 'queued' }],
] as const)('非流式 %s 按原操作确认，不要求额外生成事件', async (path, result) => {
  fetchMock.mockResolvedValueOnce(Response.json(result));
  await expect(runForegroundPlayground({ path }, new AbortController().signal)).resolves.toEqual({ status: 'succeeded', result });
});

it('请求流式输出却收到 JSON 时，仍须有明确终态', async () => {
  const send = () => runForegroundPlayground({ ...request, stream: true }, new AbortController().signal);
  fetchMock.mockResolvedValueOnce(Response.json({ choices: [{ delta: { content: 'part' } }] }));
  await expect(send()).rejects.toMatchObject({ statusCode: 502 });
  fetchMock.mockResolvedValueOnce(Response.json({ choices: [{ finish_reason: 'stop' }] }));
  await expect(send()).resolves.toMatchObject({ status: 'succeeded' });
  expect(fetchMock).toHaveBeenCalledTimes(2);
});

it.each(['error', ' '])('Messages 整包回退时不能用 %j 确认完成', async (stop_reason) => {
  fetchMock.mockResolvedValueOnce(Response.json({ type: 'message', stop_reason }));
  await expect(runForegroundPlayground({ path: '/v1/messages', stream: true }, new AbortController().signal))
    .rejects.toMatchObject({ statusCode: 502 });
});

it('整包拆流要确认每个不同候选的结束原因', async () => {
  const send = () => runForegroundPlayground({ ...request, stream: true, jsonBody: { n: 2 } }, new AbortController().signal);
  const first = { index: 0, finish_reason: 'stop' };
  for (const other of [first, { index: 1, finish_reason: 'unknown' }]) {
    fetchMock.mockResolvedValueOnce(Response.json({ choices: [first, other] }));
    await expect(send()).rejects.toMatchObject({ statusCode: 502 });
  }
  fetchMock.mockResolvedValueOnce(Response.json({ choices: [{ index: 1, finish_reason: 'length' }, first] }));
  await expect(send()).resolves.toMatchObject({ status: 'succeeded' });
});

it.each([
  { promptFeedback: { blockReason: 'SAFETY' } },
  { candidates: [], promptFeedback: { blockReasonMessage: 'Blocked' } },
  { promptFeedback: { safetyRatings: [{ blocked: true }] } },
  { candidates: [{ finishReason: 'STOP' }] },
])('Gemini 请求流式但收到完整 JSON 时保留原始结果 %j', async (result) => {
  fetchMock.mockResolvedValueOnce(Response.json(result));
  const input = { path: '/v1beta/models/demo:generateContent', stream: true };
  await expect(runForegroundPlayground(input, new AbortController().signal)).resolves.toEqual({ status: 'succeeded', result });
});

it.each([
  {}, { candidates: [] }, { promptFeedback: { blockReason: ' ', safetyRatings: [{ blocked: false }] } },
  { candidates: [{ finishReason: 'STOP' }, {}], promptFeedback: { blockReason: 'SAFETY' } },
  { candidates: [{ finishReason: ' ' }] },
])('Gemini JSON 没有明确拦截或候选未结束时拒绝成功 %j', async (result) => {
  fetchMock.mockResolvedValueOnce(Response.json(result));
  const input = { path: '/v1beta/models/demo:generateContent', stream: true };
  await expect(runForegroundPlayground(input, new AbortController().signal)).rejects.toMatchObject({ statusCode: 502 });
});

const completedStreams = [
  ['/v1/chat/completions', 'data: {"choices":[{"index":0,"delta":{"content":"雪"},"finish_reason":"stop"}]}\r\n\r\n', 'succeeded'],
  ['/v1/messages', 'event: message_stop\ndata: {"type":"message_stop"}\n\n', 'succeeded'],
  ['/v1/responses', 'event: response.completed\ndata: {"response":{"status":"completed","usage":{"output_tokens":1}}}\n\n', 'succeeded'],
  ['/v1/responses', 'data: {"type":"response.incomplete","response":{"status":"incomplete"}}\n\n', 'incomplete'],
  ['/v1beta/models/demo:streamGenerateContent?alt=sse', 'data: {"candidates":[{"finishReason":"STOP"}]}\n\n', 'succeeded'],
] as const;

it.each(completedStreams)('前台 %s 逐字节分片保留原文和业务终态 %s', async (path, body, expected) => {
  const response = sse(body);
  fetchMock.mockResolvedValueOnce(response);
  const chunks: Uint8Array[] = [];
  const outcome = await runForegroundPlayground({ path, stream: true }, new AbortController().signal, (part) => { chunks.push(part); });
  expect(outcome).toEqual({ status: expected, result: null });
  expect(Buffer.concat(chunks).toString()).toBe(body);
  expect(response.body?.locked).toBe(false);
});

it.each([
  ...completedStreams,
  ['/v1beta/models/demo:streamGenerateContent', '[{"candidates":[{"finishReason":"STOP"}]}]', 'succeeded'],
] as const)('%s 完整终帧后的读取异常保留原文和终态 %s', async (path, body, expected) => {
  const response = interruptedStream(body);
  fetchMock.mockResolvedValueOnce(response);
  await expect(runForegroundPlayground({ path, stream: true }, new AbortController().signal))
    .resolves.toEqual({ status: expected, result: { raw: body } });
  expect(response.body?.locked).toBe(false);
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it.each([
  ['/v1/messages', 'data: {"type":"message_stop"}\n'],
  ['/v1/responses', 'data: {"type":"response.incomplete"}'],
  ['/v1/chat/completions', 'data: {"choices":[{"delta":{"content":"part"}}]}\n\n'],
  ['/v1beta/models/demo:streamGenerateContent', '[{"candidates":[{"finishReason":"STOP"}]},'],
  ['/v1/messages', 'data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","input":{}}}\n\n'
    + 'data: {"type":"message_stop"}\n\n'],
  ['/v1/messages', 'data: {"type":"message_stop"}\n\nevent: error\ndata: {"error":"private"}\n\n'],
])('%s 断连时缺少完整终帧或已有错误仍失败', async (path, body) => {
  fetchMock.mockResolvedValueOnce(interruptedStream(body));
  await expect(runForegroundPlayground({ path, stream: true }, new AbortController().signal))
    .rejects.toMatchObject({ statusCode: 502, message: expect.not.stringContaining('private') });
});

it.each(['abort', 'write'])('收到终帧后主动取消或写出失败不能转为成功 %s', async (action) => {
  const reader = new AbortController();
  const response = interruptedStream('data: {"type":"message_stop"}\n\n', () => reader.abort());
  fetchMock.mockResolvedValueOnce(response);
  const running = runForegroundPlayground({ path: '/v1/messages', stream: true }, reader.signal, async () => {
    if (action === 'write') throw new Error('private-write-error');
  });
  await expect(running).rejects.toMatchObject(action === 'abort'
    ? { name: 'AbortError' }
    : { statusCode: 502, message: expect.not.stringContaining('private') });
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

it.each([true, false])('文件下载只返回完整内容，释放读取锁和取消监听，中途取消 %s', async (interrupt) => {
  const waiting = deferred<void>();
  const cancel = vi.fn();
  const stream = new ReadableStream({
    start(controller) { controller.enqueue(Buffer.from('ab')); },
    pull(controller) {
      if (interrupt) return waiting.resolve();
      controller.enqueue(Buffer.from('cd'));
      controller.close();
    },
    cancel,
  }, { highWaterMark: 0 });
  fetchMock.mockResolvedValueOnce(new Response(stream, {
    headers: { 'content-type': 'text/plain; charset=UTF-8', 'content-disposition': 'attachment; filename="notes.txt"' },
  }));
  const envelope = preparePlaygroundRequest({ path: '/v1/files/demo/content', method: 'GET', requestKind: 'empty' });
  const controller = new AbortController();
  const response = await openTestProxyResponse(envelope, controller.signal);
  const download = readTestProxyResponse(envelope, response, controller.signal);
  if (interrupt) {
    await waiting.promise;
    controller.abort();
    await expect(download).rejects.toMatchObject({ name: 'AbortError' });
    expect(cancel).toHaveBeenCalledTimes(1);
  } else {
    await expect(download).resolves.toEqual({ filename: 'notes.txt', mimeType: 'text/plain', data: 'data:text/plain;base64,YWJjZA==' });
    expect(cancel).not.toHaveBeenCalled();
  }
  expect(stream.locked).toBe(false);
  expect(getEventListeners(controller.signal, 'abort')).toHaveLength(0);
});

it('旧路径、混用身份、非白名单和附加凭据在回环前拒绝', () => {
  for (const input of [
    { ...request, downstreamKeyId: 1, forcedChannelId: 1 }, { ...request, token: 'private-token' },
    { path: '/api/trpc/settings.read' }, { path: '/gemini/v1/models/../../../api/trpc/settings.read' },
    { path: '/v1beta/models/fixture:generateContent?%6bey=private' },
    { path: '/v1/files', method: 'DELETE', requestKind: 'json' },
  ]) expect(() => jobs.start(input)).toThrow(expect.objectContaining({ statusCode: 400 }));
  expect(fetchMock).not.toHaveBeenCalled();
});
