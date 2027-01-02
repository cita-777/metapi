import {
  downstreamFormats, downstreamPath, responseText, sseData, streamedText, useProxyConformance,
  type DownstreamFormat,
} from '../../test-fixtures/proxyConformance.js';
import { sendResponseTurn, waitForResponseSocketOpen } from '../../test-fixtures/responsesWebsocket.js';
import { getRequiredRow, parseStoredJson } from '../../test-fixtures/tempDb.js';
import { parseProxySourceSnapshot } from '../../services/proxySourceSnapshot.js';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import type { ClientRequest } from 'node:http';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { afterAll, assert, beforeAll, describe, expect, it, vi } from 'vitest';
import WebSocket from 'ws';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';

// 原生 Gemini 只接受 HTTPS 站点。保持真实请求路径，在传输层接回本地 HTTP 夹具。
vi.mock('undici', async (importOriginal) => {
  const original = await importOriginal<typeof import('undici')>();
  return {
    ...original,
    fetch: (target, init) => original.fetch(
      typeof target === 'string' && target.startsWith('https://127.0.0.1:') ? target.replace('https:', 'http:') : target,
      init,
    ),
  } satisfies typeof original;
});

const matrix = downstreamFormats.flatMap((downstream) => [
  // 普通文本在 Gemini 站点走 OpenAI 兼容 Chat，原生下游才直连 generateContent。
  { downstream, platform: downstream === 'gemini' ? 'new-api' : 'gemini', upstream: 'chat' },
  { downstream, platform: 'openai', upstream: 'responses' },
  { downstream, platform: 'claude', upstream: 'messages' },
  ...(downstream === 'gemini' ? [{ downstream, platform: 'gemini', upstream: 'gemini' }] : []),
]);
const openRouterProtocols = ['chat', 'messages', 'responses'] as const;
const gateways = [
  'sub2api', 'cliproxyapi',
  'openrouter', 'orcarouter', 'cheaperinference', 'nodecode', 'new-api',
].map((platform) => ({ downstream: 'chat' as const, platform, upstream: 'chat' }));
const NOT_COVERED = {
  codex: '多轮 Responses 用例覆盖 HTTP 转发，未覆盖 OAuth 会话和令牌刷新。',
  antigravity: '需要 Google OAuth、项目绑定及 Cloud Code 内部端点。',
};

it('accounts for every registered adapter exactly once', async () => {
  const { listRegisteredPlatforms } = await import('../../services/platforms/index.js');
  const covered = new Set([...matrix, ...gateways].map(({ platform }) => platform));
  expect([...covered, ...Object.keys(NOT_COVERED)].sort()).toEqual(listRegisteredPlatforms().sort());
  for (const reason of Object.values(NOT_COVERED)) expect(reason.trim()).not.toBe('');
});

const harness = useProxyConformance();
type Fake = Awaited<ReturnType<typeof startMockUpstream>>;
let primary: Fake;
let backup: Fake;

beforeAll(async () => {
  primary = await startMockUpstream({ delayMs: 100, models: ['matrix-answer', 'mock-skill'] });
  backup = await startMockUpstream();
});
afterAll(async () => {
  await primary?.close();
  await backup?.close();
});

async function fixture(platform: string, sourceModel: string, failover = false) {
  primary.requests.length = backup.requests.length = 0;
  const created = await harness.fixture(platform, [
    { url: primary.url, sourceModel },
    ...(failover ? [{ url: backup.url, sourceModel: 'recovered' }] : []),
  ]);
  const [first, second] = created.channelIds;
  return { ...created, first, second };
}

const send = harness.send;

async function completedTrace(model: string) {
  const { listProxyDebugTraces, getProxyDebugTraceDetail } = await import('../../services/proxyDebugTraceStore.js');
  return vi.waitFor(async () => {
    const trace = (await listProxyDebugTraces({})).find((item) => item.requestedModel === model);
    expect(trace?.finalHttpStatus).toBe(200);
    return (await getProxyDebugTraceDetail(trace!.id))!;
  });
}

type Combination = typeof matrix[number];

function expectedRequest({ platform, upstream }: Combination, model: string, stream: boolean, status = 200) {
  const path = platform === 'gemini' && upstream === 'chat'
    ? '/v1beta/openai/chat/completions'
    : downstreamPath(upstream as DownstreamFormat, model, stream).split('?')[0];
  return { path, model, stream, status };
}

async function checkSuccess(row: Combination, stream: boolean) {
  const created = await fixture(row.platform, 'matrix-answer');
  const response = await send(row.downstream, created.model, created.key.key, stream);
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(primary.requests).toMatchObject([expectedRequest(row, 'matrix-answer', stream)]);
  expect(response.headers.get('content-type')).toContain(stream ? 'text/event-stream' : 'application/json');
  expect((stream ? streamedText : responseText)(row.downstream, raw), raw).toBe('ok matrix-answer');
  await harness.expectBilledOnce(created, {
    channelId: created.first, stream, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
  const [log] = await created.logs();
  expect(parseProxyLogMetadata(log.errorMessage!).protocol).toMatchObject({
    downstreamProtocol: row.downstream, upstreamProtocol: row.upstream,
    converted: row.downstream !== row.upstream, dispatchCount: 1,
    downstreamTransport: stream ? 'sse' : 'http', upstreamTransport: stream ? 'sse' : 'http',
    streamEndReason: stream ? 'completed' : null,
  });
}

it.each(openRouterProtocols)('OpenRouter 保留模型 ID 和 %s 原生路径', async (format) => {
  primary.requests.length = 0;
  const sourceModel = 'openai/gpt-x:free';
  const created = await harness.fixture('openrouter', [{ url: primary.url + '/api/v1', sourceModel }], sourceModel);
  const response = await send(format, created.model, created.key.key);
  expect(response.status).toBe(200);
  expect(responseText(format, await response.text())).toBe('ok ' + sourceModel);
  expect(primary.requests).toMatchObject([{ model: sourceModel, path: '/api' + downstreamPath(format, sourceModel, false) }]);
});

it('OpenRouter 转发日志按整次请求的阶梯价计费，目录和路由参考价保持基础档', async () => {
  const { getCachedModelPricingCatalog, getCachedModelRoutingReferenceCost } = await import('../../services/modelPricingService.js');
  const sourceModel = 'vendor/tiered';
  const upstream = await startMockUpstream({
    models: [sourceModel],
    openRouterPricing: {
      prompt: '0.000002', completion: '0.000008',
      overrides: [{ min_prompt_tokens: 2, prompt: '0.000004' }],
    },
  });
  try {
    const url = upstream.url + '/api/v1';
    const created = await harness.fixture('openrouter', [{ url, sourceModel }], sourceModel);
    const response = await send('chat', created.model, created.key.key);
    expect(response.status).toBe(200);
    expect(responseText('chat', await response.text())).toBe('ok ' + sourceModel);
    await vi.waitFor(async () => expect(await created.logs()).toHaveLength(1));
    const [log] = await created.logs();
    expect(log).toMatchObject({ status: 'success', promptTokens: 3, completionTokens: 1, estimatedCost: 0.00002 });
    expect(parseStoredJson(log.billingDetails)).toMatchObject({
      pricing: { minPromptTokens: 2, modelRatio: 2, completionRatio: 2 },
      breakdown: { inputPerMillion: 4, outputPerMillion: 8, totalCost: log.estimatedCost },
    });
    const { db, schema } = await import('../../db/index.js');
    const accountId = parseProxySourceSnapshot(log.sourceSnapshot)?.accountId;
    assert.isDefined(accountId);
    const { accounts: account, sites: site } = await getRequiredRow(db.select().from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.sites.id, schema.accounts.siteId))
      .where(eq(schema.accounts.id, accountId)));
    const input = { site, account, modelName: sourceModel };
    expect(getCachedModelRoutingReferenceCost(input)).toBe(5);
    const catalog = getCachedModelPricingCatalog(input);
    expect(catalog?.models[0].groupPricing.default).toMatchObject({ inputPerMillion: 2, outputPerMillion: 8 });
  } finally {
    await upstream.close();
  }
});

it('OpenRouter 只有管理 Key 时不会回退到账号凭据', async () => {
  primary.requests.length = 0;
  const created = await harness.fixture('openrouter', [
    { url: primary.url + '/api/v1', sourceModel: 'openai/gpt-x:free', managementOnly: true },
  ]);
  const response = await send('chat', created.model, created.key.key);
  expect(response.status).toBe(503);
  expect(primary.requests).toHaveLength(0);
});

it.each(gateways)('routes chat through $platform to $upstream', (row) => checkSuccess(row, false));

describe.each(['chat', 'messages', 'responses'] as const)('%s 请求流式响应', (format) => {
  it.each([429, 500])('上游在输出前返回 HTTP %i 时，客户端和日志均为 HTTP', async (status) => {
    withConfig({ proxyMaxChannelAttempts: 1 });
    const { model, key, logs } = await fixture('claude', 'mock-' + status);
    const response = await send(format, model, key.key, true);
    expect(response.status).toBe(status);
    expect(response.headers.get('content-type')).toContain('application/json');
    expect(await response.json()).toHaveProperty('error');
    const entries = await logs();
    expect(entries).toMatchObject([{ status: 'failed', httpStatus: status, isStream: true }]);
    expect(parseProxyLogMetadata(entries[0].errorMessage!).protocol).toMatchObject({
      downstreamProtocol: format, downstreamTransport: 'http', upstreamTransport: 'http', streamEndReason: null,
    });
  });
});

it('通过 /v1/messages 接收 Responses 完整工具事件序列时只输出一份参数并计费一次', async () => {
  const created = await fixture('openai', 'mock-skill');
  const response = await send('messages', created.model, created.key.key, true, {
    body: {
      tools: [{
        name: 'Skill',
        input_schema: {
          type: 'object', properties: { skill: { type: 'string' }, args: { type: 'string' } },
          required: ['skill'], additionalProperties: false,
        },
      }],
    },
  });
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(primary.requests).toMatchObject([{ path: '/v1/responses', model: 'mock-skill', stream: true }]);
  const events = sseData(raw);
  expect(events).toMatchObject([
    { type: 'message_start' },
    { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'call_skill', name: 'Skill', input: {} } },
    { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta' } },
    { type: 'content_block_stop', index: 0 },
    { type: 'message_delta', delta: { stop_reason: 'tool_use' } },
    { type: 'message_stop' },
  ]);
  expect(JSON.parse(events[2].delta.partial_json + events[3].delta.partial_json)).toEqual({ skill: 'demo:review' });
  await harness.expectBilledOnce(created, {
    channelId: created.first, stream: true, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});

describe.each(matrix)('$downstream via $platform to $upstream', (row) => {
  it.each([false, true])('returns content and bills once (stream=%s)', (stream) => checkSuccess(row, stream));

  it('propagates a client abort to the upstream socket', async () => {
    const { model, key, first, logs } = await fixture(row.platform, 'mock-slow');
    const controller = new AbortController();
    const response = await send(row.downstream, model, key.key, true, { signal: controller.signal });
    expect(response.status).toBe(200);
    const reader = response.body!.getReader();
    expect((await reader.read()).done).toBe(false);
    controller.abort();
    await reader.cancel().catch(() => {});
    reader.releaseLock();
    await vi.waitFor(async () => {
      expect(primary.requests).toMatchObject([{
        ...expectedRequest(row, 'mock-slow', true), aborted: true,
      }]);
      const entries = await logs();
      expect(entries).toMatchObject([{ channelId: first, status: 'failed', terminationReason: 'client_abort' }]);
      expect(parseProxyLogMetadata(entries[0].errorMessage!).protocol?.streamEndReason).toBe('client_abort');
    }, { interval: 10, timeout: 2000 });
  });

  it.each([429, 500])('switches to a second channel after HTTP %i', async (status) => {
    const source = 'mock-' + status;
    const { model, key, first, second, logs } = await fixture(row.platform, source, true);
    const response = await send(row.downstream, model, key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(200);
    expect(responseText(row.downstream, raw)).toBe('ok recovered');
    // 500 可能先在同站降级；429 则直接换通道。
    const paths = status === 500 && row.platform === 'openai'
      ? ['/v1/responses', '/v1/chat/completions', '/v1/messages']
      : status === 500 && row.platform === 'new-api'
        ? ['/v1/chat/completions', '/v1/messages', '/v1/responses']
        : [expectedRequest(row, source, false).path];
    expect(primary.requests).toMatchObject(paths.map((path) => ({ path, model: source, status, stream: false })));
    expect(backup.requests).toMatchObject([expectedRequest(row, 'recovered', false)]);
    await vi.waitFor(async () => {
      const entries = await logs();
      expect(entries.map((entry) => parseProxyLogMetadata(entry.errorMessage!).protocol?.dispatchCount))
        .toEqual([...(row.downstream === 'gemini' ? [paths.length] : paths.map(() => 1)), 1]);
      expect(entries).toMatchObject([
        // Gemini 汇总同站端点尝试，其余协议逐端点落库。
        ...(row.downstream === 'gemini' ? [source] : paths).map(() => ({
          channelId: first, httpStatus: status, terminationReason: 'upstream_error', retryCount: 0,
        })),
        { channelId: second, httpStatus: 200, status: 'success', retryCount: 1 },
      ]);
    }, { interval: 10 });
  });

  it('terminates an interrupted stream with an error', async () => {
    const { model, key, logs } = await fixture(row.platform, 'mock-500-midstream');
    const response = await send(row.downstream, model, key.key, true);
    const raw = await response.text();
    expect(response.status, raw).toBe(200);
    expect(primary.requests).toMatchObject([expectedRequest(row, 'mock-500-midstream', true)]);
    expect(raw).toContain('partial');
    const events = sseData(raw);
    const last = events.filter((event) => event !== '[DONE]').at(-1);
    if (row.downstream === 'chat') {
      expect(events.at(-1)).toBe('[DONE]');
      expect(last.choices[0].finish_reason).toBe('error');
    } else if (row.downstream === 'responses') {
      expect(last.type).toBe('response.failed');
      expect(raw).not.toContain('response.completed');
    } else {
      expect(last.error.message).toContain('mock stream interrupted');
      if (row.downstream === 'messages') expect(last.type).toBe('error');
      expect(raw).not.toMatch(/message_stop|"finishReason":"STOP"/);
    }
    await vi.waitFor(async () => {
      const entries = await logs();
      expect(entries).toMatchObject([{ status: 'failed', terminationReason: 'upstream_error' }]);
      expect(parseProxyLogMetadata(entries[0].errorMessage!).protocol).toMatchObject({
        downstreamTransport: 'sse', streamEndReason: 'upstream_error',
      });
    }, { interval: 10 });
  });

  it.each(['', 'invalid'])('rejects token "%s" before dispatch', async (token) => {
    const { model, logs } = await fixture(row.platform, 'matrix-answer');
    const response = await send(row.downstream, model, token);
    expect(response.status, await response.text()).toBe(401);
    expect(primary.requests).toEqual([]);
    expect(backup.requests).toEqual([]);
    expect(await logs()).toEqual([]);
  });
});

it('Responses WebSocket 回退到 HTTP 只使用本轮已验证密钥的路由策略并只计费一次', async () => {
  withConfig({ proxyDebugTraceEnabled: true, proxyDebugCaptureHeaders: true, proxyGlobalConcurrencyLimit: 1 });
  const { getManagedDownstreamApiKeyByToken } = await import('../../services/downstreamApiKeyService.js');
  const upstream = Fastify({ forceCloseConnections: true });
  const sourceModel = 'matrix-answer';
  const seen: Array<{ model: string; upstreamAuthOnly: boolean; threadId?: string | string[]; unexpectedHeaders: string[] }> = [];
  upstream.get('/api/pricing', async () => ({ data: [{ model_name: sourceModel, model_ratio: 1, completion_ratio: 1 }] }));
  upstream.post<{ Body: { model: string } }>('/v1/responses', async ({ body, headers }, reply) => {
    seen.push({
      model: body.model,
      upstreamAuthOnly: headers.authorization === 'Bearer fake' && !headers['x-api-key'] && !headers['x-goog-api-key'],
      threadId: headers['thread-id'],
      unexpectedHeaders: ['content-encoding', 'x-metapi-responses-websocket-transport'].filter((name) => name in headers),
    });
    const response = {
      id: 'resp_test', object: 'response', model: body.model, status: 'completed',
      output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'ok' }] }],
      usage: { input_tokens: 3, output_tokens: 1, total_tokens: 4 },
    };
    return reply.type('text/event-stream').send(`data: ${JSON.stringify({ type: 'response.completed', response })}\n\n`);
  });
  const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
  const other = await harness.fixture('openai', [{ url, sourceModel }]);
  const current = await harness.fixture('openai', [{ url, sourceModel, preserveOriginalContent: true }]);
  const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
    headers: {
      authorization: 'Bearer ' + current.key.key, 'x-api-key': other.key.key, 'x-goog-api-key': other.key.key,
      'thread-id': 'ws-thread', 'content-encoding': 'gzip',
    },
    finishRequest(request: ClientRequest) {
      request.setHeader('Connection', 'Upgrade, Authorization');
      request.end();
    },
  });
  try {
    await waitForResponseSocketOpen(socket);
    expect((await sendResponseTurn(socket, current.model)).type).toBe('response.completed');
    expect(seen).toEqual([{ model: sourceModel, upstreamAuthOnly: true, threadId: 'ws-thread', unexpectedHeaders: [] }]);
    await harness.expectBilledOnce(current, {
      channelId: current.channelIds[0], stream: true, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
    });
    expect(await getManagedDownstreamApiKeyByToken(other.key.key)).toMatchObject({
      supportedModels: [other.model], usedRequests: 0, usedCost: 0,
    });
    const detail = await completedTrace(current.model);
    expect(JSON.parse(detail.attempts.at(-1)!.memoryWriteJson!)).toMatchObject({ responseBodyMode: 'session' });
    const currentLogs = await current.logs();
    expect(parseProxyLogMetadata(currentLogs[0].errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: 'session' }]);
    const logs = JSON.stringify([currentLogs, detail]);
    const recorded = JSON.parse(detail.trace.requestHeadersJson!);
    expect(recorded).toHaveProperty('thread-id', 'ws-thread');
    expect(recorded).not.toHaveProperty('content-encoding');
    expect(recorded).not.toHaveProperty('x-metapi-responses-websocket-transport');
    for (const token of [current.key.key, other.key.key]) expect(logs.includes(token)).toBe(false);
  } finally {
    socket.close();
    await upstream.close();
  }
});

describe.each(['new-api', 'openai', 'codex'])('Responses 多轮工具调用经 %s 转发', (platform) => {
  it.each([
    { stream: false, parallel: false },
    { stream: true, parallel: false },
    { stream: true, parallel: true },
  ])('保留 reasoning、空消息与工具调用历史 (stream=$stream, 本轮并行调用=$parallel)', async ({ stream, parallel }) => {
    const upstream = Fastify({ forceCloseConnections: true });
    const path = platform === 'codex' ? '/responses' : '/v1/responses';
    const reasoning = { type: 'reasoning', id: 'rs_test', encrypted_content: 'synthetic', summary: [] };
    const inspect = (n: number) => ({
      type: 'function_call', call_id: 'call_' + n, name: 'inspect', arguments: JSON.stringify({ n }),
    });
    const calls = [1, 2].map(inspect);
    const nextCalls = parallel ? [3, 4].map(inspect) : [];
    type Input = Record<string, unknown>[];
    const seen: Input[] = [];
    upstream.get('/api/pricing', async () => ({ data: [] }));
    upstream.post<{ Body: { model: string; stream: boolean; input: Input } }>(path, async (request, reply) => {
      const { model, input, stream: upstreamStream } = request.body;
      seen.push(input);
      for (const [index, item] of input.entries()) {
        if (item.type === 'message' && !('content' in item)) {
          return reply.code(400).send({ error: { message: `Missing required parameter: 'input[${index}].content'` } });
        }
        if (item.type === 'reasoning' && (!item.id || !Array.isArray(item.summary))) {
          return reply.code(400).send({ error: { message: 'reasoning requires id and summary' } });
        }
      }
      const output = seen.length === 1 ? [reasoning, ...calls] : [
        { type: 'message', id: 'msg_done', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'ok' }] },
        ...nextCalls,
      ];
      const response = {
        object: 'response', id: 'resp_' + seen.length, model, status: 'completed', output,
        usage: { input_tokens: 3, output_tokens: 1, total_tokens: 4 },
      };
      if (!upstreamStream) return response;
      const event = { type: 'response.completed', response };
      return reply.type('text/event-stream').send(`event: response.completed\ndata: ${JSON.stringify(event)}\n\n`);
    });

    try {
      const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
      const { model, key } = await harness.fixture(platform, [{ url, sourceModel: 'gpt-5.4' }]);
      const turn = async (input: Input): Promise<{ output: Input }> => {
        const response = await send('responses', model, key.key, stream, {
          body: {
            input, store: false, include: ['reasoning.encrypted_content'],
            tools: [{ type: 'function', name: 'inspect', parameters: { type: 'object', properties: { n: { type: 'integer' } } } }],
          },
        });
        const raw = await response.text();
        expect(response.status, raw).toBe(200);
        return stream ? sseData(raw).find((event) => event.type === 'response.completed')?.response : JSON.parse(raw);
      };
      const user = { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'Check both samples' }] };
      const first = await turn([user]);
      expect(first.output).toMatchObject([reasoning, ...calls]);
      const [previousReasoning, ...previousCalls] = first.output;
      const assistant = { role: 'assistant', content: '' };
      const results = previousCalls.map(({ call_id }) => ({ type: 'function_call_output', call_id, output: 'ok' }));
      const second = await turn([user, previousReasoning, assistant, ...previousCalls, ...results]);
      expect(second.output).toMatchObject([{ role: 'assistant', content: [{ text: 'ok' }] }, ...nextCalls]);
      expect(seen).toEqual([[user], [user, previousReasoning, { ...assistant, type: 'message' }, ...previousCalls, ...results]]);
    } finally {
      await upstream.close();
    }
  });
});

describe('端点回退保留主端点真实错误', () => {
  it('chat 在 new-api 主端点返回 503、回退端点返回路径 404 时对外与最终日志保留 503', async () => {
    const { model, key, first, logs } = await fixture('new-api', 'mock-chat-503-fallback-404');
    const response = await send('chat', model, key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(503);
    expect(raw).toContain('[upstream:/v1/chat/completions]');
    expect(raw).toContain('当前分组上游负载已饱和');
    expect(raw).not.toContain('404 page not found');
    expect(primary.requests).toMatchObject([
      { path: '/v1/chat/completions', model: 'mock-chat-503-fallback-404', status: 503, stream: false },
      { path: '/v1/messages', model: 'mock-chat-503-fallback-404', status: 404, stream: false },
      { path: '/v1/responses', model: 'mock-chat-503-fallback-404', status: 404, stream: false },
    ]);
    await vi.waitFor(async () => {
      const entries = await logs();
      expect(entries).toHaveLength(3);
      expect(entries.at(-1)).toMatchObject({
        channelId: first,
        status: 'failed',
        httpStatus: 503,
        terminationReason: 'upstream_error',
        retryCount: 0,
      });
      expect(entries.at(-1)?.errorMessage).toContain('[upstream:/v1/chat/completions]');
      expect(entries.at(-1)?.errorMessage).toContain('当前分组上游负载已饱和');
    }, { interval: 10 });
  });

  it('responses 在 openai 主端点返回 503、回退端点返回路径 404 时单通道保留 503', async () => {
    const { model, key, first, logs } = await fixture('openai', 'mock-503-fallback-404');
    const response = await send('responses', model, key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(503);
    expect(raw).toContain('[upstream:/v1/responses]');
    expect(raw).toContain('当前分组上游负载已饱和');
    expect(primary.requests).toMatchObject([
      { path: '/v1/responses', model: 'mock-503-fallback-404', status: 503, stream: false },
      { path: '/v1/chat/completions', model: 'mock-503-fallback-404', status: 404, stream: false },
      { path: '/v1/messages', model: 'mock-503-fallback-404', status: 404, stream: false },
    ]);
    await vi.waitFor(async () => {
      const entries = await logs();
      expect(entries).toHaveLength(3);
      expect(entries.at(-1)).toMatchObject({
        channelId: first,
        status: 'failed',
        httpStatus: 503,
        terminationReason: 'upstream_error',
      });
      expect(entries.at(-1)?.errorMessage).toContain('当前分组上游负载已饱和');
    }, { interval: 10 });
  });

  it('gemini 兼容链路主端点返回 503、回退端点返回路径 404 时保留 503', async () => {
    const { model, key, first, logs } = await fixture('new-api', 'mock-chat-503-fallback-404');
    const response = await send('gemini', model, key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(503);
    expect(raw).toContain('[upstream:/v1/chat/completions]');
    expect(raw).toContain('当前分组上游负载已饱和');
    expect(primary.requests).toMatchObject([
      { path: '/v1/chat/completions', model: 'mock-chat-503-fallback-404', status: 503, stream: false },
      { path: '/v1/messages', model: 'mock-chat-503-fallback-404', status: 404, stream: false },
      { path: '/v1/responses', model: 'mock-chat-503-fallback-404', status: 404, stream: false },
    ]);
    await vi.waitFor(async () => {
      expect(await logs()).toMatchObject([{
        channelId: first,
        status: 'failed',
        httpStatus: 503,
        terminationReason: 'upstream_error',
      }]);
    }, { interval: 10 });
  });

  it('主端点 503 不被回退 404 盖掉后，双通道会触发换通道重试并完成计费', async () => {
    const { model, key, first, second, logs } = await fixture('openai', 'mock-503-fallback-404', true);
    const response = await send('chat', model, key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(200);
    expect(responseText('chat', raw)).toBe('ok recovered');
    expect(primary.requests).toMatchObject([
      { path: '/v1/responses', model: 'mock-503-fallback-404', status: 503, stream: false },
      { path: '/v1/chat/completions', model: 'mock-503-fallback-404', status: 404, stream: false },
      { path: '/v1/messages', model: 'mock-503-fallback-404', status: 404, stream: false },
    ]);
    expect(backup.requests).toMatchObject([
      { path: '/v1/responses', model: 'recovered', status: 200, stream: false },
    ]);
    await vi.waitFor(async () => {
      const entries = await logs();
      expect(entries).toHaveLength(4);
      expect(entries[2]).toMatchObject({
        channelId: first,
        status: 'failed',
        httpStatus: 503,
        retryCount: 0,
      });
      expect(entries[2]?.errorMessage).toContain('当前分组上游负载已饱和');
      expect(entries[3]).toMatchObject({
        channelId: second,
        status: 'success',
        httpStatus: 200,
        retryCount: 1,
        promptTokens: 3,
        completionTokens: 1,
        totalTokens: 4,
      });
    }, { interval: 10 });
  });
});

describe('Chat 流式用量', () => {
  it('上游 SSE 只有空增量时，保留上游传输方式，客户端的 JSON 错误没有流结束原因', async () => {
    withConfig({ proxyEmptyContentFailEnabled: true });
    const sourceModel = 'matrix-answer';
    const upstream = await startMockUpstream({ replay: [{
      request: { method: 'POST', path: '/v1/chat/completions', body: { model: sourceModel, stream: true, messages: [{ role: 'user' }] } },
      response: { status: 200, stream: [{ t: 0, data: { choices: [{ delta: {} }] } }, { t: 0, data: '[DONE]' }] },
    }] });
    try {
      const { model, key, logs } = await harness.fixture('new-api', [{ url: upstream.url, sourceModel }]);
      const response = await send('chat', model, key.key, true);
      expect(response.status).toBe(502);
      expect(await response.json()).toHaveProperty('error.type', 'upstream_error');
      const [log] = await logs();
      expect(parseProxyLogMetadata(log.errorMessage!).protocol).toMatchObject({
        upstreamTransport: 'sse', downstreamTransport: 'http', streamEndReason: null,
      });
    } finally { await upstream.close(); }
  });

  it('未完成的 Responses 整包不补发 Chat 用量，仍按已收到的用量结算', async () => {
    const sourceModel = 'matrix-answer';
    const upstream = await startMockUpstream({ replay: [{
      request: { method: 'POST', path: '/v1/responses', body: { model: sourceModel, stream: true, input: 'ping' } },
      response: { status: 200, body: {
        object: 'response', status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' },
        output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'partial' }] }],
        usage: { input_tokens: 3, output_tokens: 1, total_tokens: 4 },
      } },
    }] });
    try {
      const created = await harness.fixture('openai', [{ url: upstream.url, sourceModel }]);
      const response = await send('chat', created.model, created.key.key, true, {
        body: { stream_options: { include_usage: true } },
      });
      const events = sseData(await response.text());
      await harness.expectBilledOnce(created, {
        channelId: created.channelIds[0], stream: true, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
      });
      expect(events).toMatchObject([
        { choices: [{ delta: { content: 'partial' } }] }, { choices: [{ finish_reason: 'length' }] }, '[DONE]',
      ]);
      expect(events.some((event) => event.usage)).toBe(false);
    } finally { await upstream.close(); }
  });

  it.each([
    {
      platform: 'new-api', path: '/v1/chat/completions', index: 1,
      frames: [
        { choices: [{ index: 1, delta: { content: 'x<' } }] },
        { choices: [{ index: 1, finish_reason: 'stop' }], usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 } },
      ],
    },
    {
      platform: 'claude', path: '/v1/messages', index: 0,
      frames: [
        { type: 'message_start', message: { usage: { input_tokens: 3, output_tokens: 1 } } },
        { type: 'content_block_delta', delta: { type: 'text_delta', text: 'partial' } },
        { type: 'message_stop' },
      ],
    },
  ])('经 $path 保留上游记录中的文本和计费，确认结束后按请求决定是否补用量', async ({ platform, path, index, frames }) => {
    withConfig({
      proxyDebugTraceEnabled: true, proxyDebugCaptureHeaders: false,
      proxyDebugCaptureBodies: true, proxyDebugCaptureStreamChunks: true,
    });
    const sourceModel = 'matrix-answer';
    const upstream = await startMockUpstream({ replay: [{
      request: { method: 'POST', path, body: { model: sourceModel, stream: true, messages: [{ role: 'user' }] } },
      response: { status: 200, stream: frames.map((data) => ({ t: 0, data })) },
    }] });
    try {
      const created = await harness.fixture(platform, [{ url: upstream.url, sourceModel }]);
      const response = await send('chat', created.model, created.key.key, true, {
        body: { stream_options: { include_usage: true } },
      });
      const events = sseData(await response.text());
      expect(events.at(-1)).toBe('[DONE]');
      expect(events.at(platform === 'new-api' ? -2 : -3).choices).toMatchObject([{ index, finish_reason: 'stop' }]);
      expect(events.filter((item) => item.usage)).toHaveLength(1);
      await harness.expectBilledOnce(created, {
        channelId: created.channelIds[0], stream: true, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
      });
      const { trace } = await completedTrace(created.model);
      const recorded = sseData(trace.finalResponseBodyJson!);
      expect(recorded).toEqual(frames);
      expect(events.map((item) => item.choices?.[0]?.delta.content).join('')).toBe(
        recorded.map((item) => item.choices?.[0].delta?.content ?? item.delta?.text).join(''),
      );
    } finally { await upstream.close(); }
  });

  it.each([
    ['new-api', '/v1/chat/completions'], ['openai', '/v1/responses'], ['claude', '/v1/messages'],
  ])('经 %s 返回一次独立用量块，和日志、计费一致', async (platform, path) => {
    const created = await fixture(platform, 'matrix-answer');
    const response = await send('chat', created.model, created.key.key, true, {
      body: { stream_options: { include_usage: true } },
    });
    const events = sseData(await response.text());
    expect(primary.requests).toMatchObject([{ path, stream: true, status: 200 }]);
    expect(events.slice(-3)).toMatchObject([
      { choices: [{ finish_reason: 'stop' }] },
      { object: 'chat.completion.chunk', choices: [], usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 } },
      '[DONE]',
    ]);
    expect(events.filter((event) => event.usage)).toHaveLength(1);
    expect(events.filter((event) => event.choices?.some((choice: { finish_reason?: string }) => choice.finish_reason))).toHaveLength(1);
    const usage = events.at(-2).usage;
    expect(usage).toEqual({ prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 });
    await harness.expectBilledOnce(created, {
      channelId: created.first, stream: true,
      usage: { promptTokens: usage.prompt_tokens, completionTokens: usage.completion_tokens, totalTokens: usage.total_tokens },
    });
  });

  it.each([
    ['openai', 'matrix-answer', false], ['claude', 'matrix-answer', false], ['openai', 'mock-no-usage', true],
  ] as const)('经 %s 转换 %s 时按请求和上游用量决定是否发送 (include_usage=%s)', async (platform, source, include) => {
    const { model, key } = await fixture(platform, source);
    const response = await send('chat', model, key.key, true, {
      body: include ? { stream_options: { include_usage: true } } : {},
    });
    const events = sseData(await response.text());
    expect(events.at(-1)).toBe('[DONE]');
    for (const event of events.slice(0, -1)) expect(event).not.toHaveProperty('usage');
  });
});

describe('上游流的结束证据与下游事件', () => {
  const text = '片段🙂';
  const usage = { input_tokens: 3, output_tokens: 1 };
  const chatUsage = { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 };
  const geminiUsage = { promptTokenCount: 3, candidatesTokenCount: 1, totalTokenCount: 4 };
  const expectedUsage = { promptTokens: 3, completionTokens: 1, totalTokens: 4 };
  const start = { type: 'message_start', message: { id: 'msg_a', usage } };
  const stop = { type: 'message_stop' };
  const content = { role: 'model', parts: [{ text }] };
  const sources = {
    chat: {
      platform: 'gemini',
      frames: [{ choices: [{ index: 0, delta: { content: text } }], usage: chatUsage }],
      end: (limit: boolean) => [{ choices: [{ index: 0, delta: {}, finish_reason: limit ? 'length' : 'stop' }] }],
      json: { choices: [{ message: { role: 'assistant', content: text }, finish_reason: 'length' }], usage: chatUsage },
    },
    messages: {
      platform: 'claude',
      frames: [start, { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text } }],
      end: (limit: boolean) => [{ type: 'message_delta', delta: { stop_reason: limit ? 'max_tokens' : 'end_turn' } }, stop],
      json: { type: 'message', id: 'msg_a', role: 'assistant', content: [{ type: 'text', text }], stop_reason: 'max_tokens', usage },
    },
    gemini: {
      platform: 'gemini',
      frames: [{ candidates: [{ index: 0, content }], usageMetadata: geminiUsage }],
      end: (limit: boolean) => [{ candidates: [{ index: 0, finishReason: limit ? 'MAX_TOKENS' : 'STOP' }] }],
      json: { candidates: [{ content, finishReason: 'MAX_TOKENS' }], usageMetadata: geminiUsage },
    },
    responses: {
      platform: 'openai',
      frames: [{ type: 'response.output_text.delta', delta: text, item_id: 'msg_a', output_index: 0, content_index: 0, usage }],
      end: (limit: boolean) => [{
        type: limit ? 'response.incomplete' : 'response.completed',
        response: {
          status: limit ? 'incomplete' : 'completed', usage,
          ...(limit ? { incomplete_details: { reason: 'max_output_tokens' } } : {}),
        },
      }],
    },
  };

  // 同一个 Gemini 站点，普通请求走 Chat，携带调用历史才走原生端点。
  function history(downstream: DownstreamFormat) {
    const call = { name: 'read', arguments: '{}' };
    const user = { role: 'user', content: 'ping' };
    return downstream === 'responses' ? {
      input: [user, { type: 'function_call', call_id: 'c', ...call }, { type: 'function_call_output', call_id: 'c', output: 'ok' }, user],
    } : {
      messages: [user, { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', function: call }] },
        { role: 'tool', tool_call_id: 'c', content: 'ok' }, user],
    };
  }

  async function replay(downstream: DownstreamFormat, source: DownstreamFormat, upstream: unknown[] | Record<string, unknown>,
    options: { stream?: boolean; disconnect?: boolean; body?: Record<string, unknown> } = {}) {
    const { platform } = sources[source];
    const { stream = true, disconnect, body = source === 'gemini' ? history(downstream) : undefined } = options;
    const result = await harness.replay({ downstream, platform, stream, upstream, disconnect, body });
    expect(result.paths).toEqual([expectedRequest({ downstream, platform, upstream: source }, 'matrix-answer', stream).path]);
    return result;
  }

  it('非流式 Responses 保留分散在不同帧的输出和计费用量', async () => {
    const { raw, log } = await replay('responses', 'responses', [
      { type: 'response.created', response: { id: 'resp_split', usage: { input_tokens: 10 } } },
      { type: 'response.output_text.delta', delta: text, item_id: 'msg_a', output_index: 0, content_index: 0 },
      { type: 'response.completed', response: { id: 'resp_split', status: 'completed', output: [], usage: { output_tokens: 2 } } },
    ], { stream: false });
    expect(JSON.parse(raw)).toMatchObject({
      id: 'resp_split', output: [{ content: [{ text }] }], usage: { output_tokens: 2 },
    });
    const billed = { promptTokens: 10, completionTokens: 2, totalTokens: 12 };
    expect(log).toMatchObject({ status: 'success', ...billed });
    expect(parseStoredJson(log.billingDetails)).toMatchObject({ usage: billed, breakdown: { totalCost: log.estimatedCost } });
    expect(log.estimatedCost).toBeCloseTo(0.000024, 10);
  });

  const converted = ['chat', 'messages', 'gemini'] as const;
  const rows = [
    ...downstreamFormats.map((source) => ({ downstream: 'chat' as const, source })),
    ...converted.map((source) => ({ downstream: 'responses' as const, source })),
  ];

  it.each(rows)('$downstream 收到 $source 片段后正常 EOF，保留用量并且只记一次失败', async ({ downstream, source }) => {
    const { raw, log } = await replay(downstream, source, sources[source].frames);
    expect(raw).toContain(text);
    expect(sseData(raw)).not.toContain('[DONE]');
    expect(raw).not.toMatch(/"finish_reason":"(?:stop|tool_calls)"|response\.completed/);
    expect(sseData(raw).at(-1)).toMatchObject(downstream === 'chat'
      ? { choices: [{ finish_reason: 'error' }] } : { type: 'response.failed', response: { status: 'failed' } });
    expect(log).toMatchObject({ ...expectedUsage, status: 'failed', retryCount: 0, terminationReason: 'upstream_error' });
    expect(parseProxyLogMetadata(log.errorMessage!).usageSource).toBe('upstream');
    expect(parseStoredJson(log.billingDetails)).toMatchObject({ usage: expectedUsage, breakdown: { totalCost: log.estimatedCost } });
  });

  it.each(rows)('$downstream 收到 $source 完整终帧后断连仍成功', async ({ downstream, source }) => {
    const { frames, end } = sources[source];
    const { raw, log } = await replay(downstream, source, [...frames, ...end(false)], { disconnect: true });
    expect(streamedText(downstream, raw)).toBe(text);
    expect(log).toMatchObject({ ...expectedUsage, status: 'success' });
  });

  it.each(['chat', 'responses'] as const)('%s 不替未结束的第二个 Chat choice 宣告成功', async (downstream) => {
    const { raw, log } = await replay(downstream, 'chat', [
      { choices: [{ index: 1, delta: { content: 'second' } }, { index: 0, delta: { content: text } }] },
      ...sources.chat.end(false),
    ], { body: downstream === 'chat' ? { n: 2 } : {} });
    expect(log.status).toBe('failed');
    expect(sseData(raw)).not.toContain('[DONE]');
    expect(raw).not.toMatch(/response\.completed/);
    expect(sseData(raw).flatMap((event) => event.choices ?? []))
      .not.toContainEqual(expect.objectContaining({ index: 1, finish_reason: 'stop' }));
  });

  const tool = { index: 0, id: 'call_1', type: 'function', function: { name: 'read', arguments: '{' } };
  const toolFrames = {
    chat: [{ choices: [{ index: 0, delta: { tool_calls: [tool] } }] }],
    messages: [start, { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'call_1', name: 'read', input: {} } },
      { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{' } }],
    responses: [{ type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'read', arguments: '' } },
      { type: 'response.function_call_arguments.delta', output_index: 0, item_id: 'fc_1', delta: '{' }],
  };
  it.each(rows.filter((row) => row.source !== 'gemini'))('$downstream 不把 $source 残缺工具参数收尾为成功', async ({ downstream, source }) => {
    const { raw, log } = await replay(downstream, source, toolFrames[source as keyof typeof toolFrames]);
    expect(log.status).toBe('failed');
    expect(sseData(raw)).not.toContain('[DONE]');
    expect(raw).not.toMatch(/"finish_reason":"tool_calls"|response\.completed/);
    expect(raw).toContain('call_1');
  });

  function responseEvents(raw: string, terminal: string) {
    const events = sseData(raw).filter((event) => event !== '[DONE]');
    expect(events.slice(0, 2).map((event) => event.type)).toEqual(['response.created', 'response.in_progress']);
    expect(events.filter((event) => event.type === 'response.created')).toHaveLength(1);
    expect(events.at(-1)).toMatchObject({ type: 'response.' + terminal, response: { status: terminal, id: events[0].response.id } });
    for (const [i, event] of events.entries()) {
      expect(Number.isInteger(event.sequence_number)).toBe(true);
      if (i) expect(event.sequence_number).toBeGreaterThan(events[i - 1].sequence_number);
    }
    return events;
  }

  it.each(converted)('Responses 识别 $0 无 type 的顶层错误，忽略后续成功帧', async (source) => {
    const error = source === 'gemini' ? { code: 500, status: 'INTERNAL', message: 'interrupted' } : { message: 'interrupted' };
    const { raw, log } = await replay('responses', source, [...sources[source].frames, { error }, ...sources[source].end(false)]);
    expect(log).toMatchObject({ ...expectedUsage, status: 'failed' });
    expect(raw).not.toContain('response.completed');
    expect(responseEvents(raw, 'failed').at(-1).response.error.message).toBe('interrupted');
  });

  it.each(converted.flatMap((source) => [false, true].map((fallback) => ({ source, fallback }))))(
    'Responses 经 $source 触限，流式生命周期与索引完整 (整包转流=$fallback)', async ({ source, fallback }) => {
      const { frames, end, json } = sources[source];
      const { raw, log } = await replay('responses', source, fallback ? json : [...frames, ...end(true)]);
      const events = responseEvents(raw, 'incomplete');
      const item = events[2].item;
      expect(events.slice(2, -1)).toMatchObject([
        { type: 'response.output_item.added', output_index: 0, item: { id: expect.any(String), content: [] } },
        { type: 'response.content_part.added', output_index: 0, content_index: 0, item_id: item.id },
        { type: 'response.output_text.delta', output_index: 0, content_index: 0, item_id: item.id, delta: text },
        { type: 'response.output_text.done', output_index: 0, content_index: 0, item_id: item.id, text },
        { type: 'response.content_part.done', output_index: 0, content_index: 0, item_id: item.id, part: { text } },
        { type: 'response.output_item.done', output_index: 0, item: { id: item.id, status: 'incomplete' } },
      ]);
      expect(events.at(-1).response).toMatchObject({ incomplete_details: { reason: 'max_output_tokens' }, output_text: text });
      expect(raw).not.toContain('response.completed');
      expect(log.status).toBe('success');
    });

  it.each(converted)('Responses 经 %s 整包触限保留截断原因和部分正文', async (source) => {
    const { raw } = await replay('responses', source, sources[source].json, { stream: false });
    expect(JSON.parse(raw)).toMatchObject({ status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' }, output_text: text });
  });

  it.each(converted)('Responses 经 %s 正常收尾，事件有序且工具结果内部的 error 不影响状态', async (source) => {
    const { frames, end } = sources[source];
    const { raw, log } = await replay('responses', source, [
      ...frames, { tool_result: { error: { message: 'nested' } } }, ...end(false),
    ]);
    const events = responseEvents(raw, 'completed');
    expect(events.at(-1).response.output_text).toBe(text);
    expect(log.status).toBe('success');
  });

  it.each(converted)('Responses 经 %s 只有工具时保持同一个调用的参数和索引', async (source) => {
    const args = { error: '参数内的同名字段' };
    const toolEvents = {
      chat: [{ choices: [{ delta: { tool_calls: [{ ...tool, function: { name: 'read', arguments: JSON.stringify(args) } }] }, finish_reason: 'tool_calls' }] }],
      messages: [start, toolFrames.messages[1], { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: JSON.stringify(args) } },
        { type: 'content_block_stop', index: 0 }, { type: 'message_delta', delta: { stop_reason: 'tool_use' } }, stop],
      gemini: [{ candidates: [{ content: { parts: [{ functionCall: { id: 'call_1', name: 'read', args } }] }, finishReason: 'STOP' }] }],
    };
    const { raw, log } = await replay('responses', source, toolEvents[source]);
    const events = responseEvents(raw, 'completed');
    const item = events[2].item;
    expect(events.slice(2, -1)).toMatchObject([
      { type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', id: expect.any(String), call_id: 'call_1', arguments: '' } },
      { type: 'response.function_call_arguments.delta', output_index: 0, item_id: item.id, delta: JSON.stringify(args) },
      { type: 'response.function_call_arguments.done', output_index: 0, item_id: item.id, arguments: JSON.stringify(args) },
      { type: 'response.output_item.done', output_index: 0, item: { id: item.id, arguments: JSON.stringify(args) } },
    ]);
    expect(events.at(-1).response.output).toEqual([events.at(-2).item]);
    expect(log.status).toBe('success');
  });

  it('Responses 在首帧即失败或无正文时也有唯一的起始事件', async () => {
    const failed = await replay('responses', 'chat', [{ error: { message: 'failed' } }]);
    expect(responseEvents(failed.raw, 'failed')).toHaveLength(3);
    expect(failed.log.status).toBe('failed');
    const empty = await replay('responses', 'chat', sources.chat.end(false));
    expect(responseEvents(empty.raw, 'completed')).toHaveLength(3);
  });

  it.each([false, true])('Responses 为纯拒答发送 refusal 事件并保留拒答内容 (整包转流=%s)', async (fallback) => {
    const { raw } = await replay('responses', 'chat', fallback ? {
      choices: [{ message: { content: null, refusal: 'declined' }, finish_reason: 'stop' }],
    } : [
      { choices: [{ delta: { refusal: 'declined' } }] }, ...sources.chat.end(false),
    ]);
    const events = responseEvents(raw, 'completed');
    expect(events.slice(3, 7)).toMatchObject([
      { type: 'response.content_part.added', content_index: 0, part: { type: 'refusal' } },
      { type: 'response.refusal.delta', content_index: 0, delta: 'declined' },
      { type: 'response.refusal.done', content_index: 0, refusal: 'declined' },
      { type: 'response.content_part.done', content_index: 0, part: { type: 'refusal', refusal: 'declined' } },
    ]);
  });

  it.each(rows.filter((row) => row.source !== 'gemini'))('$downstream 不把 $source 残缺参数随正常终帧交付为可执行的工具', async ({ downstream, source }) => {
    const { raw, log } = await replay(downstream, source, [
      ...toolFrames[source as keyof typeof toolFrames],
      ...(source === 'chat' ? [{ choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] }] : sources[source].end(false)),
    ]);
    expect(log.status).toBe('failed');
    expect(sseData(raw)).not.toContain('[DONE]');
    expect(raw).not.toMatch(/"finish_reason":"(?:stop|tool_calls)"|response\.completed|response\.function_call_arguments\.done/);
  });

  it('Responses 转发到 Chat 时也等待规则要求的第二个候选', async () => {
    const { normalizePayloadRulesConfig } = await import('../../services/payloadRules.js');
    withConfig({ payloadRules: normalizePayloadRulesConfig({
      default: [{ models: [{ name: 'matrix-answer' }], params: { n: 2 } }],
    }) });
    const { raw, log } = await replay('responses', 'chat', [...sources.chat.frames, ...sources.chat.end(false)]);
    expect(log).toMatchObject({ ...expectedUsage, status: 'failed' });
    expect(sseData(raw).at(-1)).toMatchObject({ type: 'response.failed', response: { output_text: text } });
  });

  it('Chat 请求两个 choice 时第一个完成后仍需等待第二个出现', async () => {
    const { raw, log } = await replay('chat', 'chat', [...sources.chat.frames, ...sources.chat.end(false)], { body: { n: 2 } });
    expect(log.status).toBe('failed');
    const events = sseData(raw);
    expect(events).not.toContain('[DONE]');
    expect(events.at(-1)).toMatchObject({ error: { message: expect.any(String) } });
    expect(events.flatMap((event) => event.choices ?? []).filter((choice) => choice.finish_reason))
      .toMatchObject([{ index: 0, finish_reason: 'stop' }]);
  });

  it.each(['chat', 'responses'] as const)('%s 不把 Messages 单独的 stop_reason 和 DONE 当成 message_stop', async (downstream) => {
    const { raw, log } = await replay(downstream, 'messages', [
      ...sources.messages.frames, { type: 'message_delta', delta: { stop_reason: 'end_turn' } }, '[DONE]',
    ]);
    expect(log.status).toBe('failed');
    expect(raw).toContain(text);
    expect(raw).not.toMatch(/"finish_reason":"stop"|response\.completed|data: \[DONE\]/);
  });

  it('Messages 工具块显式结束时保留原生空对象输入', async () => {
    const { raw } = await replay('responses', 'messages', [
      start, toolFrames.messages[1], { type: 'content_block_stop', index: 0 },
      { type: 'message_delta', delta: { stop_reason: 'tool_use' } }, stop,
    ]);
    const events = responseEvents(raw, 'completed');
    expect(events.at(-1).response.output).toMatchObject([{ type: 'function_call', arguments: '{}' }]);
  });

  it('Messages 保留只在 Responses 触限终帧里出现的正文', async () => {
    const { raw, log } = await replay('messages', 'responses', [{
      type: 'response.incomplete',
      response: {
        status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' },
        output: [{ type: 'message', content: [{ type: 'output_text', text }] }],
      },
    }]);
    expect(sseData(raw).map((event) => event.delta?.text).join('')).toBe(text);
    expect(log.status).toBe('success');
  });

  it('Responses 整包失败拆流时保留部分输出、错误和已报告的用量', async () => {
    const output = [{
      id: 'msg_partial', type: 'message', role: 'assistant', status: 'incomplete',
      content: [{ type: 'output_text', text }],
    }];
    const error = { code: 'server_error', message: 'generation interrupted' };
    const { raw, log } = await replay('responses', 'responses', {
      id: 'resp_partial', object: 'response', status: 'failed', output, error, usage,
    });
    expect(log).toMatchObject({ ...expectedUsage, status: 'failed', terminationReason: 'upstream_error' });
    const events = sseData(raw);
    expect(events.filter((event) => event.type === 'response.failed')).toMatchObject([{
      response: { id: 'resp_partial', status: 'failed', output, output_text: text, error },
    }]);
    expect(raw).not.toContain('response.completed');
  });

  it.each(['completed', 'incomplete', 'failed'])('原生 Responses 已有起始事件和序号时不重复生成 (%s)', async (status) => {
    const response = { id: 'resp_test', object: 'response', output: [] };
    const type = 'response.' + status;
    const { raw, log } = await replay('responses', 'responses', [
      { type: 'response.created', sequence_number: 8, response: { ...response, status: 'in_progress' } },
      { type, sequence_number: 11, response: { ...response, status, usage } },
    ]);
    expect(sseData(raw)).toMatchObject([
      { type: 'response.created', sequence_number: 8 },
      { type, sequence_number: 11 }, '[DONE]',
    ]);
    expect(log.status).toBe(status === 'failed' ? 'failed' : 'success');
  });

  it('多候选 Chat 接收逐个确认的 finish_reason，无需额外的 DONE', async () => {
    const { raw, log } = await replay('chat', 'chat', [
      { choices: [{ index: 0, delta: { content: 'first' } }, { index: 1, delta: { content: 'second' } }] },
      ...sources.chat.end(false),
      { choices: [{ index: 1, delta: {}, finish_reason: 'stop' }] },
    ], { body: { n: 2 } });
    expect(sseData(raw).at(-1)).toBe('[DONE]');
    expect(log.status).toBe('success');
  });

  it('携带工具调用时，Responses 整包也优先保留输出触限', async () => {
    const { raw } = await replay('responses', 'chat', {
      choices: [{ finish_reason: 'length', message: { content: text, tool_calls: [
        { ...tool, function: { name: 'read', arguments: '{}' } },
      ] } }],
    }, { stream: false });
    expect(JSON.parse(raw)).toMatchObject({ status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' }, output_text: text });
  });

  it('Messages 将 Responses 明确达到输出上限的流映射为 max_tokens', async () => {
    const { raw, log } = await replay('messages', 'responses', [...sources.responses.frames, ...sources.responses.end(true)]);
    expect(raw).toContain(text);
    expect(raw).not.toContain('api_error');
    expect(sseData(raw).slice(-2)).toMatchObject([{ type: 'message_delta', delta: { stop_reason: 'max_tokens' } }, { type: 'message_stop' }]);
    expect(log.status).toBe('success');
  });

  it.each(['pause_turn', 'stop_sequence', 'refusal'])('Messages 保留原生 %s 停止原因', async (stop_reason) => {
    const stop_sequence = stop_reason === 'stop_sequence' ? 'END' : null;
    const { raw } = await replay('messages', 'messages', { ...sources.messages.json, stop_reason, stop_sequence }, { stream: false });
    expect(JSON.parse(raw)).toMatchObject({ stop_reason, stop_sequence });
  });
});
