import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import Fastify, { type FastifyInstance } from 'fastify';
import { fetch } from 'undici';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { config } from '../config.js';
import { proxyChannelCoordinator } from '../services/proxyChannelCoordinator.js';
import { canRetryProxyChannel, getProxyMaxChannelAttempts } from '../services/proxyChannelRetry.js';
import { runCodexHttpSessionTask } from './runtime/codexHttpSessionQueue.js';
import { fetchWithObservedFirstByte } from './firstByteTimeout.js';
import {
  createLogicalRequestLifecycle,
  getRequestTerminationCause,
  registerLogicalRequestLifecycle,
  runWithLogicalRequest,
} from './logicalRequestLifecycle.js';

const original = {
  proxyRequestTimeoutSec: config.proxyRequestTimeoutSec,
  proxyGlobalConcurrencyLimit: config.proxyGlobalConcurrencyLimit,
  proxyMaxChannelAttempts: config.proxyMaxChannelAttempts,
  proxySessionChannelQueueWaitMs: config.proxySessionChannelQueueWaitMs,
};

describe('逻辑代理请求生命周期', () => {
  let upstream: Server;
  let app: FastifyInstance;
  let address: string;
  let opened: ReturnType<typeof Promise.withResolvers<void>>;
  let handlerEnded: ReturnType<typeof Promise.withResolvers<void>>;
  let observedCause: ReturnType<typeof getRequestTerminationCause>;

  beforeEach(async () => {
    Object.assign(config, { proxyRequestTimeoutSec: 0, proxyGlobalConcurrencyLimit: 0, proxyMaxChannelAttempts: 3 });
    opened = Promise.withResolvers<void>();
    handlerEnded = Promise.withResolvers<void>();
    observedCause = undefined;
    upstream = createServer((request, response) => {
      if (request.url === '/ok') {
        response.end('complete');
        return;
      }
      if (request.url === '/stream') {
        response.writeHead(200, { 'content-type': 'text/plain' });
        response.write('first chunk');
      }
      opened.resolve();
    });
    await new Promise<void>((resolve, reject) => {
      upstream.once('error', reject);
      upstream.listen(0, '127.0.0.1', resolve);
    });
    const upstreamAddress = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`;
    app = Fastify();
    registerLogicalRequestLifecycle(app);
    app.post<{ Body: { mode: string } }>('/v1/chat/completions', async (request) => {
      try {
        const result = await fetchWithObservedFirstByte((signal) => fetch(`${upstreamAddress}/${request.body.mode}`, { signal }), {
          firstByteTimeoutMs: request.body.mode === 'retry' ? 20 : 0,
        });
        if (result.status === 408 && canRetryProxyChannel(0)) {
          return (await fetchWithObservedFirstByte((signal) => fetch(`${upstreamAddress}/ok`, { signal }))).text();
        }
        return await result.text();
      } finally {
        observedCause = getRequestTerminationCause(request);
        handlerEnded.resolve();
      }
    });
    app.post('/v1/responses', async (request, reply) => {
      const response = await fetchWithObservedFirstByte((signal) => fetch(`${upstreamAddress}/stream`, { signal }));
      reply.hijack();
      reply.raw.setHeader('content-type', 'text/event-stream');
      reply.raw.writeHead(200);
      reply.raw.write('data: {"type":"response.created"}\n\n');
      try {
        for await (const chunk of response.body!) reply.raw.write(chunk);
        reply.raw.end();
      } finally {
        observedCause = getRequestTerminationCause(request);
        handlerEnded.resolve();
      }
    });
    app.post('/v1/embeddings', async () => ({ ok: true }));
    app.get('/v1/models', async () => ({ data: [] }));
    address = await app.listen({ port: 0, host: '127.0.0.1' });
  });

  afterEach(async () => {
    Object.assign(config, original);
    await app?.close();
    if (upstream.listening) {
      upstream.closeAllConnections();
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });

  it('总deadline持续覆盖已收到首块的完整响应，并释放全局slot', async () => {
    config.proxyRequestTimeoutSec = 0.05;
    config.proxyGlobalConcurrencyLimit = 1;
    const response = await fetch(`${address}/v1/chat/completions`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ mode: 'stream' }),
    });
    expect(response.status).toBe(504);
    expect(await response.json()).toMatchObject({ error: { code: 'timeout' } });
    await handlerEnded.promise;
    expect(observedCause).toBe('timeout');
    expect((await app.inject({ method: 'POST', url: '/v1/embeddings' })).statusCode).toBe(200);
  });

  it('一个逻辑请求仅占一个slot，其他协议返回busy，客户端取消后恢复', async () => {
    config.proxyGlobalConcurrencyLimit = 1;
    const controller = new AbortController();
    const pending = fetch(`${address}/v1/chat/completions`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ mode: 'stream' }), signal: controller.signal,
    }).catch((error: unknown) => error);
    await opened.promise;
    const busy = await app.inject({ method: 'POST', url: '/v1/embeddings' });
    expect(busy.statusCode).toBe(429);
    expect(busy.json()).toMatchObject({ error: { code: 'rejected' } });
    expect((await app.inject({ method: 'GET', url: '/v1/models' })).statusCode).toBe(200);
    controller.abort();
    await pending;
    await handlerEnded.promise;
    expect(observedCause).toBe('client_abort');
    expect((await app.inject({ method: 'POST', url: '/v1/embeddings' })).statusCode).toBe(200);
  });

  it('首字超时仍允许通道重试，总deadline尚未到达时可成功', async () => {
    config.proxyRequestTimeoutSec = 1;
    config.proxyGlobalConcurrencyLimit = 1;
    const response = await app.inject({ method: 'POST', url: '/v1/chat/completions', payload: { mode: 'retry' } });
    expect(response.statusCode).toBe(200);
    expect(response.body).toBe('complete');
    expect(observedCause).toBeUndefined();
  });

  it('流式响应已经发头后仍在总deadline结束，并给出流内错误', async () => {
    config.proxyRequestTimeoutSec = 0.05;
    const response = await fetch(`${address}/v1/responses`, { method: 'POST' });
    expect(response.status).toBe(200);
    const body = await response.text();
    expect(body).toContain('response.created');
    expect(body).toContain('event: error');
    expect(body).toContain('timeout');
    await handlerEnded.promise;
    expect(observedCause).toBe('timeout');
  });

});

describe('逻辑请求配置与调度队列', () => {
  afterEach(() => { Object.assign(config, original); });

  it('Codex 等待队列的首字节超时不会在前序 turn 结束后发送已过期请求', async () => {
    const started = Promise.withResolvers<void>();
    const gate = Promise.withResolvers<void>();
    const first = runCodexHttpSessionTask('test-queue', async () => { started.resolve(); await gate.promise; });
    await started.promise;
    const controller = new AbortController();
    const dispatched: string[] = [];
    const cancelled = runCodexHttpSessionTask('test-queue', async () => { dispatched.push('cancelled'); }, controller.signal);
    const next = runCodexHttpSessionTask('test-queue', async () => { dispatched.push('next'); });
    try {
      controller.abort(new Error('first byte timeout'));
      await expect(cancelled).rejects.toThrow('first byte timeout');
      expect(dispatched).toEqual([]);
    } finally { gate.resolve(); }
    await Promise.all([first, next]);
    expect(dispatched).toEqual(['next']);
  });

  it.each(['completed', 'upstream_error'] as const)('已确认的终态 %s 禁止再派发渠道重试', (cause) => {
    const lifecycle = createLogicalRequestLifecycle();
    try {
      runWithLogicalRequest(lifecycle, () => {
        lifecycle.terminate(cause);
        expect(canRetryProxyChannel(0)).toBe(false);
      });
    } finally { lifecycle.release(); }
  });

  it('配置按请求快照，终止原因先到先定且释放幂等', () => {
    config.proxyMaxChannelAttempts = 2;
    const lifecycle = createLogicalRequestLifecycle();
    runWithLogicalRequest(lifecycle, () => {
      config.proxyMaxChannelAttempts = 6;
      expect(getProxyMaxChannelAttempts()).toBe(2);
      lifecycle.terminate('timeout');
      lifecycle.terminate('client_abort');
      expect(getRequestTerminationCause()).toBe('timeout');
      expect(canRetryProxyChannel(0)).toBe(false);
    });
    lifecycle.release();
    lifecycle.release();
  });

  it('等待站点租约期间总deadline取消队列，不留待发请求', async () => {
    config.proxySessionChannelQueueWaitMs = 5000;
    const held = await proxyChannelCoordinator.acquireSiteLease({ siteId: 8771, maxConcurrency: 1 });
    if (held.status !== 'acquired') throw new Error('test setup failed');
    config.proxyRequestTimeoutSec = 0.03;
    const lifecycle = createLogicalRequestLifecycle();
    try {
      await expect(runWithLogicalRequest(lifecycle, () => proxyChannelCoordinator.acquireSiteLease({ siteId: 8771, maxConcurrency: 1 }))).rejects.toMatchObject({ cause: 'timeout' });
      expect(proxyChannelCoordinator.getSiteLoadSnapshot({ siteId: 8771, maxConcurrency: 1 }).waitingCount).toBe(0);
    } finally {
      lifecycle.release();
      held.lease.release();
    }
  });
});
