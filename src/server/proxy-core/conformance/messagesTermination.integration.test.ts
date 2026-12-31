import { sseData, useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { parseStoredJson } from '../../test-fixtures/tempDb.js';
import { parseProxyLogMetadata, type StreamEndReason } from '../../../shared/proxyLogMeta.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import type { ServerResponse } from 'node:http';
import { expect, it, onTestFinished, vi } from 'vitest';
import { proxyChannelCoordinator } from '../../services/proxyChannelCoordinator.js';

const harness = useProxyConformance();
const sessionId = '00000000-0000-4000-8000-000000000001';
const body = { metadata: { user_id: 'user_' + 'a'.repeat(64) + '_account__session_' + sessionId } };
const usage = { promptTokens: 3, completionTokens: 1, totalTokens: 4 };
const frame = (type: string, fields = {}) => 'event: ' + type + '\ndata: ' + JSON.stringify({ type, ...fields }) + '\n\n';
const prefix = frame('message_start', { message: { id: 'msg_1', usage: { input_tokens: 3 } } })
  + frame('content_block_start', { index: 0, content_block: { type: 'text', text: '' } })
  + frame('content_block_delta', { index: 0, delta: { type: 'text_delta', text: 'partial' } })
  + frame('content_block_stop', { index: 0 })
  + frame('message_delta', { delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } });
const stop = frame('message_stop');
const error = frame('error', { error: { type: 'api_error', message: 'upstream broke' } });

const pathsByPlatform = {
  claude: '/v1/messages',
  gemini: '/v1beta/openai/chat/completions',
  openai: '/v1/responses',
};

async function readUntil(reader: ReadableStreamDefaultReader<Uint8Array>, marker?: string) {
  const decoder = new TextDecoder();
  let raw = '';
  while (!marker || !raw.includes(marker)) {
    const chunk = await reader.read();
    if (chunk.done) break;
    raw += decoder.decode(chunk.value, { stream: true });
  }
  if (marker) expect(raw).toContain(marker);
  return raw + decoder.decode();
}

async function fixture(platform: keyof typeof pathsByPlatform, onRequest: (response: ServerResponse) => void) {
  const upstream = Fastify({ forceCloseConnections: true });
  const sourceModel = 'matrix-answer';
  const paths: string[] = [];
  const arrived = Promise.withResolvers<ServerResponse>();
  const closed = Promise.withResolvers<void>();
  upstream.post('/*', (request, reply) => {
    paths.push(request.url);
    reply.hijack();
    reply.raw.once('close', () => closed.resolve());
    reply.raw.writeHead(200, { 'content-type': 'text/event-stream' });
    arrived.resolve(reply.raw);
    onRequest(reply.raw);
  });
  upstream.get('/api/pricing', () => ({ data: [{ model_name: sourceModel, model_ratio: 1, completion_ratio: 1 }] }));
  onTestFinished(() => upstream.close());
  const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
  const created = await harness.fixture(platform, [{ url, sourceModel }, { url: url + '/backup', sourceModel: 'backup' }]);
  const channelId = created.channelIds[0];
  const sticky = proxyChannelCoordinator.buildStickySessionKey({
    clientKind: 'claude_code', sessionId, requestedModel: created.model, downstreamPath: '/v1/messages',
    downstreamApiKeyId: created.key.id,
  });
  const controller = new AbortController();
  const send = () => harness.send('messages', created.model, created.key.key, true, { body, signal: controller.signal });
  const check = async (
    reason: StreamEndReason,
    failCount: number,
    expected: { httpStatus: number; downstreamTransport: 'sse' | 'http' } = { httpStatus: 200, downstreamTransport: 'sse' },
  ) => {
    const { httpStatus, downstreamTransport } = expected;
    const success = reason === 'completed';
    const { db, schema } = await import('../../db/index.js');
    await vi.waitFor(async () => {
      expect(await created.logs()).toHaveLength(1);
      expect(proxyChannelCoordinator.getStickyChannelId(sticky)).toBe(success ? channelId : null);
    });
    const [log] = await created.logs();
    expect(log).toMatchObject({
      status: success ? 'success' : 'failed', terminationReason: reason, isStream: true,
      channelId, downstreamApiKeyId: created.key.id, retryCount: 0, httpStatus,
    });
    const meta = parseProxyLogMetadata(log.errorMessage ?? '');
    expect(meta.protocol).toMatchObject({
      downstreamProtocol: 'messages', downstreamTransport, dispatchCount: 1,
      streamEndReason: downstreamTransport === 'sse' ? reason : null,
    });
    if (httpStatus === 200) {
      expect(meta.usageSource).toBe('upstream');
      expect(log).toMatchObject({ ...usage, estimatedCost: 0.000008 });
      expect(parseStoredJson(log.billingDetails)).toMatchObject({ usage, breakdown: { totalCost: log.estimatedCost } });
    } else {
      expect(log.estimatedCost ?? 0).toBe(0);
      expect(log.totalTokens ?? 0).toBe(0);
    }
    const key = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, created.key.id)).get();
    expect(key).toMatchObject({ usedRequests: 1, usedCost: log.estimatedCost ?? 0 });
    const channel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channelId)).get();
    expect(channel).toMatchObject({ successCount: Number(success), failCount, totalCost: success ? log.estimatedCost : 0 });
    expect(paths).toEqual([pathsByPlatform[platform]]);
    await closed.promise;
    return log;
  };
  return { send, check, controller, sticky, channelId, arrived: arrived.promise };
}

it.each(['stop', 'error', 'eof', 'read', 'abort', 'deadline', 'first-byte'])(
  'Messages 终止后核对下游字节、上游次数、日志、费用、健康和绑定 %s', async (mode) => {
    const timed = mode === 'deadline' || mode === 'first-byte';
    const test = await fixture('claude', (raw) => {
      if (mode === 'first-byte') return;
      raw.write(prefix);
      if (mode === 'stop') raw.end(stop);
      if (mode === 'eof') raw.end();
      if (mode === 'error') raw.end(error);
    });
    if (mode !== 'stop') proxyChannelCoordinator.bindStickyChannel(test.sticky, test.channelId);
    if (timed) {
      withConfig({ proxyFirstByteTimeoutSec: 1, proxyRequestTimeoutSec: 2, proxyMaxChannelAttempts: 1 });
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      onTestFinished(() => { vi.useRealTimers(); });
    }
    const pending = test.send();
    const upstream = await test.arrived;
    if (mode === 'first-byte') {
      await vi.advanceTimersByTimeAsync(1000);
      vi.useRealTimers();
      const response = await pending;
      expect(response.status).toBe(408);
      expect(response.headers.get('content-type')?.split(';')[0]).toBe('application/json');
      expect(await response.json()).toMatchObject({ error: { message: expect.stringMatching(/first byte timeout/i) } });
      const log = await test.check('timeout', 1, { httpStatus: 408, downstreamTransport: 'http' });
      expect(log.errorMessage).toMatch(/first byte timeout/i);
      return;
    }
    const response = await pending;
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')?.split(';')[0]).toBe('text/event-stream');
    const reader = response.body!.getReader();
    let raw = await readUntil(reader, prefix);
    if (mode === 'abort') {
      test.controller.abort();
      await reader.cancel().catch(() => {});
      expect(raw).toBe(prefix);
      await test.check('client_abort', 0);
      return;
    }
    if (mode === 'read') upstream.destroy();
    if (mode === 'deadline') {
      await vi.advanceTimersByTimeAsync(2000);
      vi.useRealTimers();
    }
    raw += await readUntil(reader);
    if (mode === 'deadline') {
      expect(sseData(raw).at(-1)).toMatchObject({ type: 'error', error: { type: 'timeout_error' } });
      expect(raw).not.toContain('message_stop');
      await test.check('timeout', 0);
      return;
    }
    expect(raw).toBe(prefix + (mode === 'stop' ? stop : mode === 'error' ? error : ''));
    const log = await test.check(mode === 'stop' ? 'completed' : 'upstream_error', mode === 'stop' ? 0 : 1);
    if (mode === 'error') expect(log.errorMessage).toContain('upstream broke');
    if (mode === 'eof') expect(log.errorMessage).toMatch(/stream closed before message_stop/i);
    if (mode === 'read') expect(log.errorMessage).toMatch(/terminated|interrupt|closed|socket/i);
  },
);

it.each([
  {
    platform: 'gemini', marker: 'finish_reason',
    sse: 'data: {"choices":[{"delta":{"content":"partial"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}\n\n',
  },
  {
    platform: 'openai', marker: 'response.completed',
    sse: frame('response.created', { response: { usage: { input_tokens: 3, output_tokens: 1 } } })
      + frame('response.output_text.delta', { delta: 'partial' }) + 'data: [DONE]\n\n',
  },
] as const)('转为 Messages 时缺少 $marker，保留用量且不重放', async ({ platform, marker, sse }) => {
  const test = await fixture(platform, (raw) => raw.end(sse));
  proxyChannelCoordinator.bindStickyChannel(test.sticky, test.channelId);
  const response = await test.send();
  expect(response.status).toBe(200);
  const raw = await response.text();
  expect(raw).toContain('partial');
  expect(raw).not.toMatch(/message_delta|message_stop/);
  expect((await test.check('upstream_error', 1)).errorMessage).toContain('stream closed before ' + marker);
});

it.each([
  ['gemini', undefined], ['openai', undefined], ['openai', 'content_filter'], ['openai', 'max_output_tokens'],
] as const)('收到 Messages 结束帧后才发送用量，客户端和账单都只完成一次 %s %s', async (platform, reason) => {
  const test = await fixture(platform, (raw) => {
    if (platform === 'openai') {
      const response = reason ? { status: 'incomplete', incomplete_details: { reason } } : { status: 'completed' };
      raw.write(frame('response.output_text.delta', { delta: 'partial' }) + frame('response.' + response.status, { response }));
      return;
    }
    raw.write('data: {"choices":[{"index":0,"delta":{"content":"partial"},"finish_reason":"stop"}]}\n\n');
  });
  const response = await test.send();
  // 强制把结束帧的事件名、数据和分隔空行拆开，避免依赖 HTTP 合并写入。
  const reader = response.body!.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      for (const byte of chunk) controller.enqueue(Uint8Array.of(byte));
    },
  })).getReader();
  const raw = await readUntil(reader, stop);
  expect(sseData(raw).at(-2).usage.output_tokens).toBe(0);
  expect((await reader.read()).done).toBe(true);
  (await test.arrived).end(platform === 'openai' ? frame('response.usage', { usage: { input_tokens: 3, output_tokens: 1 } })
    : 'data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}\n\ndata: [DONE]\n\n');
  expect(sseData(raw).map((event) => event.type)).toEqual([
    'message_start', 'content_block_start', 'content_block_delta', 'content_block_stop', 'message_delta', 'message_stop',
  ]);
  await test.check('completed', 0);
});

it.each(['abort', 'deadline', 'read', 'error'])('Chat 等待用量期间 %s 不改变已完成的消息', async (mode) => {
  const test = await fixture('gemini', (raw) => {
    raw.write('data: {"choices":[{"delta":{"content":"partial"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}\n\n'
      + 'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n');
  });
  withConfig({ proxyRequestTimeoutSec: 0.1 });
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  onTestFinished(() => { vi.useRealTimers(); });
  const response = await test.send();
  const reader = response.body!.getReader();
  await readUntil(reader, stop);
  const upstream = await test.arrived;
  if (mode === 'abort') test.controller.abort();
  if (mode === 'read') upstream.destroy();
  if (mode === 'error') upstream.write(error);
  await vi.advanceTimersByTimeAsync(500);
  vi.useRealTimers();
  if (mode !== 'abort') expect((await reader.read()).done).toBe(true);
  await test.check('completed', 0);
});
