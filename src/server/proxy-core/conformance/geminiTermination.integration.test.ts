import { clientRequest } from '../../../../test/fixtures/clients/index.mjs';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { responseText, useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { getRequiredRow, parseStoredJson } from '../../test-fixtures/tempDb.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import type { ServerResponse } from 'node:http';
import { afterAll, beforeAll, expect, it, onTestFinished, vi } from 'vitest';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import { getCurrentRequestLifecycle } from '../logicalRequestLifecycle.js';
import { proxyChannelCoordinator } from '../../services/proxyChannelCoordinator.js';

const harness = useProxyConformance();
const upstream = Fastify({ forceCloseConnections: true });
const sourceModel = 'gemini-3-pro-fixture';
const usageMetadata = { promptTokenCount: 3, candidatesTokenCount: 1, totalTokenCount: 4 };
const chatUsage = { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 };
const usage = { promptTokens: 3, completionTokens: 1, totalTokens: 4 };
const partial = { candidates: [{ content: { parts: [{ text: '首段' }] } }], usageMetadata };
const complete = { candidates: [{ finishReason: 'MAX_TOKENS' }], usageMetadata };
const frame = (payload: unknown) => `data: ${JSON.stringify(payload)}\n\n`;
const sse = { 'content-type': 'text/event-stream' };
let url: string;
let serve: (response: ServerResponse, index: number) => void;
let sends: number;
let lifecycle: ReturnType<typeof getCurrentRequestLifecycle>;

beforeAll(async () => {
  const pricing = () => ({ data: [{ model_name: sourceModel, model_ratio: 1, completion_ratio: 1 }] });
  upstream.get('/api/pricing', pricing);
  upstream.get('/backup/api/pricing', pricing);
  upstream.post('/*', (_request, reply) => {
    reply.hijack();
    serve(reply.raw, sends++);
  });
  url = await upstream.listen({ host: '127.0.0.1', port: 0 });
  fetchMock.mockImplementation((target: string, init: RequestInit) => {
    const { pathname, search } = new URL(target);
    if (init.method === 'POST') lifecycle = getCurrentRequestLifecycle();
    return fetch(url + pathname + search, init);
  });
});
afterAll(() => upstream.close());

async function fixture(handler: typeof serve, platform = 'gemini', backup = false) {
  serve = handler;
  sends = 0;
  const channel = { url, sourceModel };
  return harness.fixture(platform, backup ? [channel, { ...channel, url: url + '/backup' }] : [channel]);
}
type Fixture = Awaited<ReturnType<typeof fixture>>;

async function addSiteAddresses() {
  const { db, schema } = await import('../../db/index.js');
  const { id: siteId } = await getRequiredRow(db.select().from(schema.sites).where(eq(schema.sites.url, url)));
  await db.insert(schema.siteApiEndpoints).values([0, 1].map((sortOrder) => ({
    siteId, url: `${url}/api-${sortOrder}`, sortOrder,
  }))).run();
  return async () => {
    const addresses = await db.select().from(schema.siteApiEndpoints).where(eq(schema.siteApiEndpoints.siteId, siteId)).all();
    expect(addresses).toHaveLength(2);
    for (const address of addresses) {
      expect(address).toMatchObject({ cooldownUntil: null, lastFailedAt: null, lastFailureReason: null });
    }
  };
}

async function readSse(response: Response, onFirstFrame: () => void) {
  // 在客户端拆分传输块，覆盖 UTF-8 字符和帧分隔符跨多次读取的情况。
  const reader = response.body!.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      for (const byte of chunk) controller.enqueue(Uint8Array.of(byte));
    },
  })).getReader();
  const decoder = new TextDecoder();
  let raw = '';
  let receivedFrame = false;
  while (true) {
    const chunk = await reader.read().catch(() => null);
    if (!chunk || chunk.done) {
      reader.releaseLock();
      expect(receivedFrame).toBe(true);
      return { raw: raw + decoder.decode(), interrupted: !chunk };
    }
    raw += decoder.decode(chunk.value, { stream: true });
    if (!receivedFrame && /\r?\n\r?\n/.test(raw)) {
      receivedFrame = true;
      onFirstFrame();
    }
  }
}

function request({ model, key }: Fixture, route: 'public' | 'alias' | 'internal' = 'public', stream = true, signal?: AbortSignal) {
  const name = route === 'internal'
    ? stream ? '/v1internal:streamGenerateContent?alt=sse' : '/v1internal:generateContent'
    : stream ? 'geminiStream' : 'gemini';
  const { path, method, headers, body } = clientRequest(name, model, key.key);
  const target = route === 'alias' ? path.replace('/v1beta/', '/gemini/v1/') : path;
  return fetch(harness.address + target, { signal, method, headers, body: JSON.stringify(body) });
}

async function expectKeyCost(created: Fixture, usedCost: number) {
  const { db, schema } = await import('../../db/index.js');
  await vi.waitFor(async () => {
    const key = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, created.key.id)).get();
    expect(key).toMatchObject({ usedRequests: 1, usedCost });
  }, { interval: 10 });
}

async function checkOutcome(created: Fixture, reason: 'upstream_error' | 'completed' | 'client_abort' | 'timeout', {
  metered = true, stream = true, sseUpstream = true, sseDownstream = stream,
  httpStatus = { upstream_error: 502, completed: 200, client_abort: 499, timeout: 504 }[reason],
}: {
  metered?: boolean;
  stream?: boolean;
  sseUpstream?: boolean;
  sseDownstream?: boolean;
  httpStatus?: number;
} = {}) {
  const { db, schema } = await import('../../db/index.js');
  await vi.waitFor(async () => expect(await created.logs()).toHaveLength(1), { interval: 10 });
  const entries = await created.logs();
  expect(sends).toBe(1);
  expect(entries).toMatchObject([{
    channelId: created.channelIds[0], status: reason === 'completed' ? 'success' : 'failed',
    httpStatus, terminationReason: reason, retryCount: 0, isStream: stream,
    ...(metered ? usage : { totalTokens: null, estimatedCost: null }),
  }]);
  const [log] = entries;
  expect(parseProxyLogMetadata(log.errorMessage!).protocol).toMatchObject({
    dispatchCount: 1,
    upstreamTransport: sseUpstream ? 'sse' : 'http',
    downstreamTransport: sseDownstream ? 'sse' : 'http',
    streamEndReason: sseDownstream || (sseUpstream && reason === 'completed') ? reason : null,
  });
  if (metered) {
    expect(log.estimatedCost).toBeCloseTo(0.000008, 10);
    expect(parseStoredJson(log.billingDetails)).toMatchObject({ usage, breakdown: { totalCost: log.estimatedCost } });
  }
  await expectKeyCost(created, log.estimatedCost ?? 0);
  const channel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, created.channelIds[0])).get();
  expect(channel).toMatchObject({
    successCount: Number(reason === 'completed'), failCount: Number(reason === 'upstream_error'),
  });
  return log;
}

it.each([
  ['public', 'gemini'], ['alias', 'antigravity'], ['internal', 'gemini'], ['internal', 'antigravity'],
] as const)('%s / %s 缺一个候选的结束原因时保留所有已发内容，正常关闭且只扣一次', async (route, platform) => {
  const payload = { ...partial, candidates: [{ index: 1, finishReason: 'STOP' }, ...partial.candidates] };
  const wrapped = { response: payload };
  const created = await fixture((res) => res.writeHead(200, sse).end(frame(platform === 'antigravity' ? wrapped : payload)), platform, true);
  const response = await request(created, route);
  expect(response.status).toBe(200);
  expect(await response.text()).toBe(frame(route === 'internal' ? wrapped : payload));
  expect((await checkOutcome(created, 'upstream_error')).errorMessage).toContain('finishReason');
});

it.each([': heartbeat\r\n\r\n', 'data: {"candidates":[', frame({ usageMetadata })])('正常 EOF 保留原字节并记失败 %j', async (raw) => {
  const created = await fixture((res) => res.writeHead(200, sse).end(raw));
  const response = await request(created);
  expect(await response.text()).toBe(raw);
  await checkOutcome(created, 'upstream_error', { metered: raw.includes('usageMetadata') });
});

it.each([{ candidates: [{ finishReason: 'SAFETY' }] }, { promptFeedback: { blockReason: 'SAFETY' } }])(
  '结束或合法阻止反馈后继续读取注释和尾帧用量 %j', async (event) => {
    const raw = frame(event) + ': ping\r\n\r\n' + frame({ usageMetadata }).trimEnd();
    const created = await fixture((res) => res.writeHead(200, sse).end(raw));
    const response = await request(created, 'alias');
    expect(await response.text()).toBe(raw);
    await checkOutcome(created, 'completed');
  },
);

it.each(['', frame(partial)])('流内错误只转发一次，已写入后不重试 %j', async (prefix) => {
  const raw = prefix + 'event: error\r\ndata: {"error":{"code":503,"message":"busy"}}\r\n\r\n';
  const created = await fixture((res) => res.writeHead(200, sse).end(raw), 'gemini', true);
  expect(await (await request(created)).text()).toBe(raw);
  expect((await checkOutcome(created, 'upstream_error', { metered: !!prefix })).errorMessage).toContain('busy');
});

it.each(['internal', 'aggregate'] as const)('Antigravity 错误流在 %s 路径保留错误帧中的思考和缓存用量', async (route) => {
  const raw = frame({ response: {
    candidates: partial.candidates, usage_metadata: { prompt_token_count: 19, cached_content_token_count: 5 },
  } }) + frame({ response: {
    error: { code: 503, message: 'busy' }, usage_metadata: {
      candidates_token_count: 6, thoughts_token_count: 3, total_token_count: 28,
    },
  } });
  const created = await fixture((res) => res.writeHead(200, sse).end(raw), 'antigravity');
  if (route === 'internal') {
    expect(await (await request(created, 'internal')).text()).toBe(raw);
  } else {
    const response = await harness.send('chat', created.model, created.key.key);
    expect(response.status).toBe(502);
    await response.text();
  }
  await vi.waitFor(async () => expect(await created.logs()).toHaveLength(1));
  const [log] = await created.logs();
  expect(sends).toBe(1);
  expect(log).toMatchObject({
    status: 'failed', promptTokens: 19, completionTokens: 9, totalTokens: 28, estimatedCost: 0.000056,
  });
  expect(parseStoredJson(log.billingDetails)).toMatchObject({ usage: { billablePromptTokens: 14, cacheReadTokens: 5 } });
  await expectKeyCost(created, 0.000056);
});

it('空流在发出响应前明确失败', async () => {
  const created = await fixture((res) => res.writeHead(200, sse).end());
  const response = await request(created);
  expect(response.status).toBe(502);
  expect(response.headers.get('content-type')).toContain('application/json');
  expect(await response.json()).toHaveProperty('error.message');
  await checkOutcome(created, 'upstream_error', { metered: false, sseDownstream: false });
});

it.each(['candidates', 'truncated'] as const)('Gemini 错误中已经生成候选或正文截断时不换通道 (%s)', async (mode) => {
  const created = await fixture((res) => {
    const body = JSON.stringify([{ candidates: partial.candidates }]);
    res.writeHead(404, {
      'content-type': 'application/json', connection: 'close',
      'content-length': Buffer.byteLength(body) + Number(mode === 'truncated'),
    }).end(body);
  }, 'gemini', true);
  const response = await request(created, 'public', false);
  const httpStatus = mode === 'truncated' ? 502 : 404;
  expect(response.status).toBe(httpStatus);
  await response.text();
  await checkOutcome(created, 'upstream_error', { stream: false, metered: false, sseUpstream: false, httpStatus });
});

it.each([true, false])('非成功 SSE 错误即使断流也要结算收到的用量，截断 %s', async (truncated) => {
  const error = frame({ error: { code: 503, message: 'busy' } });
  const tail = frame({ usageMetadata });
  const created = await fixture((res) => {
    res.writeHead(503, {
      ...sse, connection: 'close', 'content-length': Buffer.byteLength(error + tail) + Number(truncated),
    });
    res.write(error, () => res.end(tail));
  }, 'gemini', true);
  const response = await request(created);
  const httpStatus = truncated ? 502 : 503;
  expect(response.status).toBe(httpStatus);
  if (truncated) expect(await response.json()).toHaveProperty('error.type', 'upstream_error');
  else expect(await response.text()).toBe(error + tail);
  await checkOutcome(created, 'upstream_error', { sseDownstream: !truncated, httpStatus });
});

it.each([false, true])('首个完整事件前读取失败，仅在未报告用量时换通道 (已有用量=%s)', async (metered) => {
  const first = metered ? frame({ usageMetadata }).trimEnd() : 'data: {';
  const created = await fixture((res, index) => {
    if (!index) res.writeHead(200, { ...sse, 'content-length': String(Buffer.byteLength(first) + 60), connection: 'close' }).end(first);
    else res.writeHead(200, sse).end(frame(complete));
  }, 'gemini', true);
  const response = await request(created);
  if (metered) {
    expect(response.status).toBe(502);
    expect(await response.json()).toHaveProperty('error.type', 'upstream_error');
    await checkOutcome(created, 'upstream_error', { sseDownstream: false });
    return;
  }
  expect(await response.text()).toBe(frame(complete));
  await vi.waitFor(async () => expect(await created.logs()).toHaveLength(2));
  expect(sends).toBe(2);
  const entries = await created.logs();
  expect(entries).toMatchObject([
    { channelId: created.channelIds[0], status: 'failed', retryCount: 0, totalTokens: null, estimatedCost: null },
    { channelId: created.channelIds[1], status: 'success', retryCount: 1, ...usage },
  ]);
  expect(entries.map((entry) => parseProxyLogMetadata(entry.errorMessage!).protocol)).toMatchObject([
    { dispatchCount: 1, upstreamTransport: 'sse', downstreamTransport: 'http', streamEndReason: null },
    { dispatchCount: 1, upstreamTransport: 'sse', downstreamTransport: 'sse', streamEndReason: 'completed' },
  ]);
  await expectKeyCost(created, 0.000008);
});

it.each(['upstream_error', 'client_abort', 'timeout'] as const)('客户端确认首段后触发 %s，及时释放上游并保留一次费用', async (reason) => {
  const controller = new AbortController();
  const raw = frame(partial);
  let upstreamResponse: ServerResponse;
  let closed = false;
  const created = await fixture((res) => {
    upstreamResponse = res;
    res.once('close', () => { closed = true; });
    res.writeHead(200, { ...sse, 'content-length': String(Buffer.byteLength(raw) + 60), connection: 'close' });
    res.write(raw);
  }, 'gemini', true);
  const sticky = proxyChannelCoordinator.buildStickySessionKey({
    requestedModel: created.model, downstreamPath: '/v1beta/models', sessionId: 'other', downstreamApiKeyId: created.key.id,
  });
  proxyChannelCoordinator.bindStickyChannel(sticky, created.channelIds[0]);
  try {
    const response = await request(created, 'public', true, controller.signal);
    expect(response.headers.get('content-type')).toContain('text/event-stream');
    const result = await readSse(response, () => {
      if (reason === 'client_abort') controller.abort();
      if (reason === 'upstream_error') upstreamResponse!.end();
      if (reason === 'timeout') lifecycle!.terminate('timeout');
    });
    expect(result).toEqual({ raw, interrupted: true });
    await vi.waitFor(() => expect(closed).toBe(true));
    await checkOutcome(created, reason);
    expect(proxyChannelCoordinator.getStickyChannelId(sticky)).toBe(created.channelIds[0]);
  } finally {
    proxyChannelCoordinator.clearStickyChannel(sticky);
    controller.abort();
  }
});

it.each(['public', 'internal'] as const)('账户强制聚合在 %s 路径不返回缺少结束原因的片段', async (route) => {
  const created = await fixture((res) => res.writeHead(200, sse).end(frame({ response: partial })), 'antigravity');
  const response = await request(created, route, false);
  expect(response.status).toBe(502);
  expect(await response.json()).toHaveProperty('error.message');
  expect((await checkOutcome(created, 'upstream_error', { stream: false })).errorMessage).toContain('finishReason');
});

it.each(['chat', 'messages', 'responses'] as const)('%s 经 Antigravity 聚合失败时不换站点地址，只结算一次已报告的用量', async (format) => {
  const raw = frame({ response: partial }) + frame({ response: { usageMetadata } }).trimEnd();
  const created = await fixture((res) => res.writeHead(200, sse).end(raw), 'antigravity');
  const checkAddresses = await addSiteAddresses();
  const response = await harness.send(format, created.model, created.key.key);
  expect(response.status).toBe(502);
  const body = await response.text();
  expect(JSON.parse(body)).toEqual({
    error: { type: 'upstream_error', message: expect.stringContaining('Incomplete Gemini upstream stream') },
  });
  expect(body).not.toMatch(/首段|candidates|usage|token|finishReason|v1internal|aggregateFailure/i);
  const log = await checkOutcome(created, 'upstream_error', { stream: false });
  expect(parseProxyLogMetadata(log.errorMessage!)).toMatchObject({
    usageSource: 'upstream', protocol: { downstreamProtocol: format, upstreamProtocol: 'gemini' },
  });
  await checkAddresses();
});

function interruptAggregate(res: ServerResponse, type: 'sse' | 'json') {
  const body = { response: { candidates: partial.candidates } };
  const raw = type === 'sse' ? frame(body) : JSON.stringify(body);
  res.writeHead(200, {
    'content-type': type === 'sse' ? 'text/event-stream' : 'application/json',
    'content-length': Buffer.byteLength(raw) + 1, connection: 'close',
  }).end(raw);
}

it.each([
  ['chat', 'sse'], ['messages', 'sse'], ['responses', 'sse'],
  ['chat', 'json'], ['messages', 'json'], ['responses', 'json'],
] as const)('%s 经 Antigravity 聚合 %s 未收到用量就断开，不计费、不记地址失败', async (format, type) => {
  const created = await fixture((res) => interruptAggregate(res, type), 'antigravity');
  const checkAddresses = await addSiteAddresses();
  const response = await harness.send(format, created.model, created.key.key);
  expect(response.status).toBe(502);
  await checkAddresses();
  expect(await response.json()).toEqual({
    error: { type: 'upstream_error', message: expect.stringContaining('Incomplete Gemini upstream stream') },
  });
  await checkOutcome(created, 'upstream_error', { stream: false, metered: false, sseUpstream: type === 'sse' });
});

it('Antigravity 聚合读取中断未报告用量时只换一次通道，仅结算备用通道', async () => {
  const created = await fixture((res, index) => {
    if (index === 0) return interruptAggregate(res, 'sse');
    res.writeHead(200, sse).end(frame({ response: partial }) + frame({ response: complete }));
  }, 'antigravity', true);
  const checkAddresses = await addSiteAddresses();
  const response = await harness.send('chat', created.model, created.key.key);
  expect(response.status).toBe(200);
  expect(responseText('chat', await response.text())).toBe('首段');
  expect(sends).toBe(2);
  await checkAddresses();
  expect(await created.logs()).toMatchObject([
    { channelId: created.channelIds[0], httpStatus: 502, retryCount: 0, totalTokens: null, estimatedCost: null },
    { channelId: created.channelIds[1], httpStatus: 200, retryCount: 1, ...usage, estimatedCost: 0.000008 },
  ]);
  await expectKeyCost(created, 0.000008);
});

it.each(['completed', 'incomplete', 'unmetered'])('Antigravity 聚合失败换通道时独立结算每次尝试 (第二次 %s)', async (mode) => {
  const finished = mode === 'completed';
  const metered = mode !== 'unmetered';
  const second = {
    candidates: [{ content: { parts: [{ text: '第二次' }] }, ...(finished && { finishReason: 'STOP' }) }],
    ...(metered && { usageMetadata: { promptTokenCount: 6, candidatesTokenCount: 2, totalTokenCount: 8 } }),
  };
  const created = await fixture((res, index) => {
    res.writeHead(200, sse).end(frame({ response: index === 0 ? partial : second }));
  }, 'antigravity', true);
  const checkAddresses = await addSiteAddresses();
  const response = await harness.send('chat', created.model, created.key.key);
  expect(response.status).toBe(finished ? 200 : 502);
  const body = await response.text();
  expect(body).not.toContain('首段');
  if (finished) expect(responseText('chat', body)).toBe('第二次');
  else expect(body).not.toMatch(/第二次|usage|token|v1internal/i);
  expect(sends).toBe(2);
  expect(await created.logs()).toMatchObject([
    { channelId: created.channelIds[0], status: 'failed', httpStatus: 502, retryCount: 0, ...usage, estimatedCost: 0.000008 },
    {
      channelId: created.channelIds[1], retryCount: 1, status: finished ? 'success' : 'failed', httpStatus: finished ? 200 : 502,
      ...(metered
        ? { promptTokens: 6, completionTokens: 2, totalTokens: 8, estimatedCost: 0.000016 }
        : { promptTokens: null, completionTokens: null, totalTokens: null, estimatedCost: null, billingDetails: null }),
    },
  ]);
  await expectKeyCost(created, metered ? 0.000024 : 0.000008);
  await checkAddresses();
});

function mockPendingAggregate(mode: 'metered' | 'unmetered' | 'late-success') {
  const readingNextFrame = Promise.withResolvers<AbortSignal>();
  const encode = (response: unknown) => new TextEncoder().encode(frame({ response }));
  const originalFetch = fetchMock.getMockImplementation()!;
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  onTestFinished(() => {
    vi.useRealTimers();
    fetchMock.mockImplementation(originalFetch);
  });
  fetchMock.mockImplementation((target: string, init: RequestInit) => {
    if (init.method !== 'POST' || sends > 0) return originalFetch(target, init);
    sends++;
    return new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encode(mode === 'metered' ? partial : { candidates: partial.candidates }));
        init.signal!.addEventListener('abort', () => {
          if (mode === 'late-success') {
            controller.enqueue(encode(complete));
            controller.close();
          } else {
            controller.error(init.signal!.reason);
          }
        }, { once: true });
      },
      // 初始帧已填满队列，聚合器读取后才会请求下一帧。
      pull() { readingNextFrame.resolve(init.signal!); },
    }), { headers: sse });
  });
  return readingNextFrame.promise;
}

it.each(['client_abort', 'timeout'] as const)('Antigravity 聚合未收到用量时发生 %s，不换地址，通道健康度不变', async (reason) => {
  withConfig({ proxyRequestTimeoutSec: 2 });
  const created = await fixture((res) => res.writeHead(500).end(), 'antigravity', true);
  const checkAddresses = await addSiteAddresses();
  const controller = new AbortController();
  const reading = mockPendingAggregate('unmetered');
  const pending = harness.send('chat', created.model, created.key.key, false, { signal: controller.signal });
  const signal = await reading;
  if (reason === 'client_abort') {
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
  } else {
    await vi.advanceTimersByTimeAsync(2000);
    const response = await pending;
    expect(response.status).toBe(504);
    expect(await response.json()).toMatchObject({ error: { type: 'timeout_error' } });
  }
  vi.useRealTimers();
  await vi.waitFor(() => expect(signal.reason).toMatchObject({
    cause: reason, statusCode: reason === 'client_abort' ? 499 : 504,
  }));
  // 执行器还没有返回响应，沿用执行中止日志的状态码。
  await checkOutcome(created, reason, { metered: false, stream: false, httpStatus: 0 });
  await checkAddresses();
});

it.each(['metered', 'unmetered', 'late-success'] as const)('Antigravity 聚合时首字节超时只结算实际用量 (%s)', async (mode) => {
  withConfig({ proxyFirstByteTimeoutSec: 1, proxyMaxChannelAttempts: 1 });
  const created = await fixture((res) => res.writeHead(500).end(), 'antigravity');
  const checkAddresses = await addSiteAddresses();
  const reading = mockPendingAggregate(mode);
  const pending = harness.send('chat', created.model, created.key.key);
  await reading;
  await vi.advanceTimersByTimeAsync(1000);
  vi.useRealTimers();
  const response = await pending;
  expect(response.status).toBe(408);
  expect(await response.json()).toEqual({
    error: {
      type: 'upstream_error',
      message: '[upstream:/v1internal:streamGenerateContent?alt=sse] Upstream returned HTTP 408: first byte timeout (1s)',
    },
  });
  const log = await checkOutcome(created, 'timeout', { stream: false, httpStatus: 408, metered: mode !== 'unmetered' });
  expect(log.errorMessage).toContain('first byte timeout');
  await checkAddresses();
});

it.each(['antigravity', 'new-api'])('%s 普通 HTTP 错误正文里的用量不触发聚合失败计费', async (platform) => {
  withConfig({ disableCrossProtocolFallback: true });
  const payload = { error: { code: 502, message: 'Incomplete Gemini upstream stream' }, usageMetadata };
  const created = await fixture((res) => res.writeHead(502, { 'content-type': 'application/json' }).end(JSON.stringify(payload)), platform);
  const response = await harness.send('chat', created.model, created.key.key);
  expect(response.status).toBe(502);
  expect(await response.json()).toHaveProperty('error.message');
  await checkOutcome(created, 'upstream_error', { metered: false, stream: false, sseUpstream: false });
});

it.each(['public', 'internal'] as const)('账户流转 %s JSON 时分开聚合无下标候选的工具调用、概率和安全评级', async (route) => {
  const early = { category: 'HARM_CATEGORY_HARASSMENT', probability: 'LOW' };
  const latest = { ...early, probability: 'HIGH' };
  const token = { token: 'a', logProbability: -0.5 };
  const call = { functionCall: { id: 'lookup_1', name: 'lookup', args: {} }, thoughtSignature: 'signature' };
  const first = { content: { parts: [{ text: 'a' }] }, logprobsResult: { chosenCandidates: [token] } };
  const raw = frame({ response: {
    promptFeedback: { safetyRatings: [early] },
    candidates: [
      { ...first, safetyRatings: [early] },
      { content: { parts: [call] }, safetyRatings: [early] },
    ],
  } }) + frame({ response: {
    promptFeedback: { safetyRatings: [latest] },
    candidates: [
      { ...first, safetyRatings: [latest], finishReason: 'MAX_TOKENS' },
      { finishReason: 'STOP' },
    ], usageMetadata,
  } });
  const created = await fixture((res) => res.writeHead(200, sse).end(raw), 'antigravity');
  const response = await request(created, route, false);
  const expected = {
    promptFeedback: { safetyRatings: [latest] }, usageMetadata,
    candidates: [
      { index: 0, content: { role: 'model', parts: [{ text: 'aa' }] }, finishReason: 'MAX_TOKENS',
        logprobsResult: { chosenCandidates: [token, token] }, safetyRatings: [latest] },
      { index: 1, content: { role: 'model', parts: [call] }, finishReason: 'STOP', safetyRatings: [early] },
    ],
  };
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(route === 'internal' ? { response: expected } : expected);
  await checkOutcome(created, 'completed', { stream: false });
});

it.each(['gemini', 'new-api', 'antigravity'])('%s 非法 JSON 只返回通用 502', async (platform) => {
  const created = await fixture((res) => res.writeHead(200, { 'content-type': 'application/json' }).end('private upstream detail'), platform);
  const response = await request(created, 'public', false);
  expect(response.status).toBe(502);
  const payload = await response.json();
  expect(payload).toHaveProperty('error.message');
  expect(JSON.stringify(payload)).not.toContain('private upstream detail');
  await checkOutcome(created, 'upstream_error', { metered: false, stream: false, sseUpstream: false });
});

it.each([true, false])('无反馈的空 JSON 按空回复设置记账并原样返回 (enabled=%s)', async (enabled) => {
  withConfig({ proxyEmptyContentFailEnabled: enabled });
  const raw = '{ "candidates": [] }';
  const created = await fixture((res) => res.writeHead(200, { 'content-type': 'application/json' }).end(raw));
  const response = await request(created, 'public', false);
  expect(response.status).toBe(200);
  expect(await response.text()).toBe(raw);
  await checkOutcome(created, enabled ? 'upstream_error' : 'completed', { metered: false, stream: false, sseUpstream: false });
});

it.each(['eof', 'read', 'multi'] as const)('兼容 Chat 流 %s 不补结束候选或错误', async (mode) => {
  let upstreamResponse: ServerResponse;
  const raw = frame({
    choices: [{ index: 0, delta: { content: 'first' }, finish_reason: mode === 'multi' ? 'stop' : null },
      ...(mode === 'multi' ? [{ index: 1, delta: { content: 'other' } }] : [])],
    usage: chatUsage,
  });
  const created = await fixture((res) => {
    upstreamResponse = res;
    res.writeHead(200, sse).write(raw);
    if (mode !== 'read') res.end();
  }, 'new-api', true);
  const response = await request(created);
  const result = await readSse(response, () => {
    if (mode === 'read') upstreamResponse!.destroy();
  });
  expect(result.interrupted).toBe(mode === 'read');
  expect(result.raw).toContain('first');
  expect(result.raw).not.toMatch(/finishReason|error/);
  await checkOutcome(created, 'upstream_error');
});

it.each([
  ['gemini', 'short'], ['gemini', 'error'], ['gemini', 'array'],
  ['chat', 'short'], ['chat', 'error'], ['chat', 'array'],
] as const)('%s 强制聚合在 %s 时保留用量，不向下游发送半段回答', async (format, mode) => {
  const raw = frame({ response: partial });
  const created = await fixture((res) => {
    if (mode === 'array') {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify([{ response: partial }]));
    } else if (mode === 'short') {
      res.writeHead(200, { ...sse, connection: 'close', 'content-length': String(Buffer.byteLength(raw) + 60) }).end(raw);
    } else {
      res.writeHead(200, sse).end(raw + frame({ error: { code: 503, message: 'unavailable' } }));
    }
  }, 'antigravity');
  const response = format === 'gemini'
    ? await request(created, 'internal', false)
    : await harness.send(format, created.model, created.key.key);
  const payload = await response.json();
  expect(response.status).toBe(502);
  expect(payload).toHaveProperty('error.message');
  expect(JSON.stringify(payload)).not.toMatch(/首段|unavailable|usage|token|v1internal|aggregateFailure/i);
  await checkOutcome(created, 'upstream_error', { stream: false, sseUpstream: mode !== 'array' });
});

it.each(['gemini', 'new-api'])('%s 读取异常前已收到的无空行用量帧也要结算，不能再发送新事件', async (platform) => {
  let upstreamResponse: ServerResponse;
  const native = platform === 'gemini';
  const first = frame(native ? { candidates: partial.candidates } : { choices: [{ delta: { content: '首段' } }] });
  const last = frame(native ? { usageMetadata } : { choices: [], usage: chatUsage });
  const created = await fixture((res) => {
    upstreamResponse = res;
    res.writeHead(200, sse).write(first + last.trimEnd());
  }, platform);
  const response = await request(created);
  const result = await readSse(response, () => upstreamResponse!.destroy());
  expect(result.interrupted).toBe(true);
  if (native) expect(result.raw).toBe(first);
  else expect(result.raw).toContain('首段');
  expect(result.raw).not.toMatch(/finishReason|error|usageMetadata/);
  await checkOutcome(created, 'upstream_error');
});

it('首段前客户端断开时取消上游，不换通道，不处罚通道', async () => {
  const controller = new AbortController();
  let started = false;
  let closed = false;
  const created = await fixture((res) => {
    res.once('close', () => { closed = true; });
    res.writeHead(200, sse).write('data: {');
    started = true;
  }, 'gemini', true);
  const pending = request(created, 'public', true, controller.signal);
  await vi.waitFor(() => expect(started).toBe(true));
  controller.abort();
  await expect(pending).rejects.toThrow();
  await vi.waitFor(() => expect(closed).toBe(true));
  await checkOutcome(created, 'client_abort', { metered: false, sseDownstream: false });
});

it('HTTP 错误里报告的原生用量也只结算一次', async () => {
  const payload = { error: { code: 502, message: 'unavailable' }, usageMetadata };
  const created = await fixture((res) => res.writeHead(502, { 'content-type': 'application/json' }).end(JSON.stringify(payload)));
  const response = await request(created, 'public', false);
  expect(response.status).toBe(502);
  expect(await response.json()).toEqual(payload);
  await checkOutcome(created, 'upstream_error', { stream: false, sseUpstream: false });
});

it('兼容上游的 HTTP 错误包含用量时仍然按该次尝试结算', async () => {
  withConfig({ disableCrossProtocolFallback: true });
  const payload = { error: { message: 'unavailable' }, usage: chatUsage };
  const created = await fixture((res) => res.writeHead(502, { 'content-type': 'application/json' }).end(JSON.stringify(payload)), 'new-api');
  const response = await request(created, 'public', false);
  expect(response.status).toBe(502);
  expect(await response.json()).toHaveProperty('error.message');
  await checkOutcome(created, 'upstream_error', { stream: false, sseUpstream: false });
});

it('有明确阻止标记的反馈不受空回复失败设置影响', async () => {
  withConfig({ proxyEmptyContentFailEnabled: true });
  const payload = { promptFeedback: { safetyRatings: [{ blocked: true }] } };
  const created = await fixture((res) => res.writeHead(200, sse).end(frame(payload)));
  expect(await (await request(created)).text()).toBe(frame(payload));
  await checkOutcome(created, 'completed', { metered: false });
});

it.each([false, true])('兼容流未请求 SSE 时只返回已完成的 JSON 序列 (finished=%s)', async (finished) => {
  const raw = frame({
    choices: [{ index: 0, delta: { content: 'partial' }, finish_reason: finished ? 'stop' : null }],
    usage: chatUsage,
  });
  const created = await fixture((res) => res.writeHead(200, sse).end(raw), 'new-api');
  const sample = clientRequest('geminiStream', created.model, created.key.key);
  const response = await fetch(harness.address + sample.path.split('?')[0], {
    method: sample.method, headers: sample.headers, body: JSON.stringify(sample.body),
  });
  const payload = await response.json();
  expect(response.status).toBe(finished ? 200 : 502);
  if (finished) {
    expect(payload).toMatchObject([
      { candidates: [{ content: { parts: [{ text: 'partial' }] } }] },
      { candidates: [{ finishReason: 'STOP' }] },
    ]);
  } else {
    expect(payload).toHaveProperty('error.message');
    expect(JSON.stringify(payload)).not.toContain('partial');
  }
  await checkOutcome(created, finished ? 'completed' : 'upstream_error', { sseDownstream: false });
});

it('强制聚合兼容未标明 SSE 类型的账户帧，保留尾帧用量', async () => {
  const raw = frame({ response: complete }) + frame({ response: { usageMetadata } }).trimEnd();
  const created = await fixture((res) => res.writeHead(200).end(raw), 'antigravity');
  const response = await request(created, 'public', false);
  expect(response.status).toBe(200);
  expect(await response.json()).toMatchObject(complete);
  await checkOutcome(created, 'completed', { stream: false });
});
