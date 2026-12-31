import { Response } from 'undici';
import { assert, describe, expect, it, onTestFinished, vi } from 'vitest';

import { parseProxyUsage } from '../services/proxyUsageParser.js';
import { createLogicalRequestLifecycle, runWithLogicalRequest } from './logicalRequestLifecycle.js';
import {
  fetchWithObservedFirstByte,
  getObservedResponseMeta,
  isObservedFirstByteTimeoutResponse,
} from './firstByteTimeout.js';

function buildDelayedResponse(bodyText: string, delayMs: number, status = 200): Response {
  const encoder = new TextEncoder();
  let timer: ReturnType<typeof setTimeout>;
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      timer = setTimeout(() => {
        controller.enqueue(encoder.encode(bodyText));
        controller.close();
      }, delayMs);
    },
    cancel() { clearTimeout(timer); },
  });
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
}

describe('fetchWithObservedFirstByte', () => {
  it.each(['headers', 'read'])('在 %s 阶段取消时，即使 fetch 已不再监听信号也要停止读取首段', async (stage) => {
    const lifecycle = createLogicalRequestLifecycle();
    onTestFinished(() => lifecycle.release());
    const headers = Promise.withResolvers<Response>();
    const reading = Promise.withResolvers<void>();
    const cancel = vi.fn();
    const body = Promise.withResolvers<ReadableStreamDefaultController<Uint8Array>>();
    const response = new Response(new ReadableStream<Uint8Array>({
      start(controller) { body.resolve(controller); },
      pull() { reading.resolve(); },
      cancel,
    }, { highWaterMark: 0 }));
    const request = runWithLogicalRequest(lifecycle, () => fetchWithObservedFirstByte(() => headers.promise));
    headers.resolve(response);
    if (stage === 'read') await reading.promise;
    lifecycle.terminate('client_abort');
    // 让已返回的响应交给读取方。若未取消，关闭模拟流让断言立即报告错误。
    await Promise.resolve();
    if (!cancel.mock.calls.length) (await body.promise).close();
    await expect(request).rejects.toBe(lifecycle.signal.reason);
    expect(cancel).toHaveBeenCalledTimes(1);
  });

  it('replays the first chunk and records first-byte latency when upstream responds in time', async () => {
    const response = await fetchWithObservedFirstByte(
      async () => buildDelayedResponse('hello world', 5),
      {
        firstByteTimeoutMs: 100,
        startedAtMs: Date.now(),
      },
    );

    expect(response.status).toBe(200);
    expect(await response.text()).toBe('hello world');

    const meta = getObservedResponseMeta(response);
    expect(meta?.timedOutBeforeFirstByte).toBe(false);
    expect(meta?.firstByteLatencyMs).toBeGreaterThanOrEqual(0);
    expect(meta?.firstByteLatencyMs).toBeLessThan(100);
  });

  it('returns a synthetic timeout response when upstream sends no first byte before the deadline', async () => {
    const response = await fetchWithObservedFirstByte(
      async () => buildDelayedResponse('too late', 80),
      {
        firstByteTimeoutMs: 10,
        startedAtMs: Date.now(),
      },
    );

    expect(response.status).toBe(408);
    expect(await response.text()).toContain('first byte timeout');
    expect(isObservedFirstByteTimeoutResponse(response)).toBe(true);

    const meta = getObservedResponseMeta(response);
    expect(meta?.timedOutBeforeFirstByte).toBe(true);
    expect(meta?.firstByteLatencyMs).toBeNull();
  });

  it.each(['sync', 'async'])('超时中止后保留聚合失败的内部用量，仍返回原来的 408 (%s)', async (mode) => {
    vi.useFakeTimers();
    onTestFinished(() => { vi.useRealTimers(); });
    const aggregateFailure = {
      upstreamPath: '/test', upstreamHeaders: null, upstreamUsagePresent: true,
      parsedUsage: parseProxyUsage({ usageMetadata: { totalTokenCount: 4 } }),
    };
    const pending = Promise.withResolvers<Response>();
    const result = fetchWithObservedFirstByte((signal) => {
      const finish = () => pending.resolve(Object.assign(new Response('partial', { status: 502 }), { aggregateFailure }));
      assert.isDefined(signal);
      signal.addEventListener('abort', () => mode === 'sync' ? finish() : setTimeout(finish, 1));
      return pending.promise;
    }, { firstByteTimeoutMs: 10 });
    await vi.advanceTimersByTimeAsync(11);
    const response = await result;
    expect(response.status).toBe(408);
    expect(await response.text()).toBe('first byte timeout (1s)');
    expect(getObservedResponseMeta(response)).toEqual({ timedOutBeforeFirstByte: true, firstByteLatencyMs: null });
    expect(response).toHaveProperty('aggregateFailure', aggregateFailure);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each(['immediate', 'late'])('中止后等待有上限，能处理 dispatch 拒绝并清理定时器 (%s)', async (mode) => {
    vi.useFakeTimers();
    onTestFinished(() => { vi.useRealTimers(); });
    const pending = Promise.withResolvers<Response>();
    const settled = vi.fn();
    const result = fetchWithObservedFirstByte((signal) => {
      assert.isDefined(signal);
      if (mode === 'immediate') signal.addEventListener('abort', () => pending.reject(signal.reason));
      return pending.promise;
    }, { firstByteTimeoutMs: 10 }).then(settled);
    await vi.advanceTimersByTimeAsync(mode === 'immediate' ? 10 : 10 + 25);
    expect(settled).toHaveBeenCalledWith(expect.objectContaining({ status: 408 }));
    if (mode === 'late') pending.reject(new Error('late dispatch rejection'));
    await result;
    expect(vi.getTimerCount()).toBe(0);
  });
});
