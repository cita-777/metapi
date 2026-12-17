import { migrateTestDb } from '../../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { afterAll, beforeAll, describe, expect, it, onTestFinished, vi } from 'vitest';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';
import { parseProxyLogMessageMeta } from '../../services/proxyLogMessage.js';

const formats = ['chat', 'responses', 'messages', 'gemini'] as const;
type Format = typeof formats[number];
const matrix = formats.flatMap((downstream) => [
  // 普通文本在 Gemini 站点走 OpenAI 兼容 Chat，原生下游才直连 generateContent。
  { downstream, platform: downstream === 'gemini' ? 'new-api' : 'gemini', upstream: 'chat' },
  { downstream, platform: 'openai', upstream: 'responses' },
  { downstream, platform: 'claude', upstream: 'messages' },
  ...(downstream === 'gemini' ? [{ downstream, platform: 'gemini', upstream: 'gemini' }] : []),
]);
const gateways = [
  'one-api', 'one-hub', 'done-hub', 'veloera', 'sub2api', 'cliproxyapi',
  'orcarouter', 'cheaperinference', 'anyrouter',
].map((platform) => ({ downstream: 'chat' as const, platform, upstream: platform === 'anyrouter' ? 'messages' : 'chat' }));
const NOT_COVERED = {
  codex: '需要 OAuth 账户与 Codex 专用 Responses 传输、会话和令牌刷新。',
  'gemini-cli': '需要 Google OAuth、项目 ID 与 v1internal 请求封装。',
  antigravity: '需要 Google OAuth、项目绑定及 Cloud Code 内部端点。',
};

it('accounts for every registered adapter exactly once', async () => {
  const { listRegisteredPlatforms } = await import('../../services/platforms/index.js');
  const covered = new Set([...matrix, ...gateways].map(({ platform }) => platform));
  expect([...covered, ...Object.keys(NOT_COVERED)].sort()).toEqual(listRegisteredPlatforms().sort());
  for (const reason of Object.values(NOT_COVERED)) expect(reason.trim()).not.toBe('');
});

const app = Fastify({ forceCloseConnections: true });
type Fake = Awaited<ReturnType<typeof startMockUpstream>>;
let primary: Fake;
let backup: Fake;
let address: string;
let database: Awaited<ReturnType<typeof migrateTestDb>>;
let serial = 0;

beforeAll(async () => {
  database = await migrateTestDb();
  const { config } = await import('../../config.js');
  config.notifyEnabled = false;
  config.proxyMaxChannelAttempts = 2;
  config.proxyRequestTimeoutSec = 4;
  config.proxyFirstByteTimeoutSec = 0;
  primary = await startMockUpstream({ delayMs: 100, models: ['matrix-answer'] });
  backup = await startMockUpstream();
  await app.register((await import('../../routes/proxy/router.js')).proxyRoutes);
  address = await app.listen({ host: '127.0.0.1', port: 0 });
});
afterAll(async () => {
  await app.close();
  await primary?.close();
  await backup?.close();
});

async function fixture(platform: string, sourceModel: string, failover = false) {
  const { db, schema } = database;
  await db.delete(schema.tokenRoutes).run();
  await db.delete(schema.sites).run();
  primary.requests.length = backup.requests.length = 0;
  const model = 'matrix-' + ++serial;
  const key = await db.insert(schema.downstreamApiKeys).values({
    key: 'fixture-' + model, name: model, supportedModels: JSON.stringify([model]),
  }).returning().get();
  const route = await db.insert(schema.tokenRoutes).values({
    modelPattern: model, displayName: model,
  }).returning().get();

  async function channel(server: Fake, actual: string, priority: number) {
    const site = await db.insert(schema.sites).values({
      name: model + '-' + priority, url: server.url, platform,
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fake', apiToken: 'fake', extraConfig: '{"credentialMode":"apikey"}',
    }).returning().get();
    return (await db.insert(schema.routeChannels).values({
      accountId: account.id, routeId: route.id, sourceModel: actual, priority,
    }).returning().get()).id;
  }
  const first = await channel(primary, sourceModel, 0);
  const second = failover ? await channel(backup, 'recovered', 1) : undefined;
  (await import('../../services/tokenRouter.js')).invalidateTokenRouterCache();
  return {
    key, model, first, second,
    logs: () => db.select().from(schema.proxyLogs).where(eq(schema.proxyLogs.routeId, route.id))
      .orderBy(schema.proxyLogs.id).all(),
  };
}

function pathFor(format: Format, model: string, stream: boolean) {
  if (format === 'gemini') return `/v1beta/models/${model}:${stream ? 'streamGenerateContent?alt=sse' : 'generateContent'}`;
  return '/v1/' + (format === 'chat' ? 'chat/completions' : format);
}

function send(
  format: Format, model: string, token: string, stream = false,
  options: { signal?: AbortSignal; toolHistory?: boolean } = {},
) {
  const headers = new Headers({ 'content-type': 'application/json' });
  if (token) {
    if (format === 'messages') headers.set('x-api-key', token);
    else if (format === 'gemini') headers.set('x-goog-api-key', token);
    else headers.set('authorization', 'Bearer ' + token);
  }
  const messages = [
    { role: 'user', content: 'ping' },
    ...(options.toolHistory ? [
      { role: 'assistant', tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'ping', arguments: '{}' } }] },
      { role: 'tool', tool_call_id: 'call_1', content: 'pong' },
    ] : []),
  ];
  const body = format === 'gemini' ? { contents: [{ role: 'user', parts: [{ text: 'ping' }] }] }
    : format === 'responses' ? { model, stream, input: 'ping' }
    : { model, stream, max_tokens: 32, messages };
  return fetch(address + pathFor(format, model, stream), { method: 'POST', headers, signal: options.signal, body: JSON.stringify(body) });
}

function content(format: Format, raw: string) {
  const json = JSON.parse(raw);
  switch (format) {
    case 'chat': return json.choices[0].message.content;
    case 'messages': return json.content[0].text;
    case 'responses': return json.output[0].content[0].text;
    case 'gemini': return json.candidates[0].content.parts[0].text;
  }
}

function frames(raw: string) {
  expect(raw.endsWith('\n\n')).toBe(true);
  return raw.split(/\r?\n/).filter((line) => line.startsWith('data:')).map((line) => {
    const payload = line.slice(5).trim();
    return payload === '[DONE]' ? payload : JSON.parse(payload);
  });
}

function streamContent(format: Format, raw: string) {
  const events = frames(raw);
  switch (format) {
    case 'chat':
      expect(events.at(-1)).toBe('[DONE]');
      expect(events.some((e) => e.choices?.[0]?.finish_reason === 'stop')).toBe(true);
      return events.map((e) => e.choices?.[0]?.delta.content).join('');
    case 'responses':
      expect(events.some((e) => e.type === 'response.completed')).toBe(true);
      return events.filter((e) => e.type === 'response.output_text.delta').map((e) => e.delta).join('');
    case 'messages':
      expect(events.some((e) => e.type === 'message_stop')).toBe(true);
      return events.map((e) => e.delta?.text).join('');
    case 'gemini':
      expect(events.at(-1).candidates[0].finishReason).toBe('STOP');
      return events.flatMap((e) => e.candidates[0].content?.parts ?? []).map((p) => p.text).join('');
  }
}

type Combination = typeof matrix[number];

function expectedRequest({ platform, upstream }: Combination, model: string, stream: boolean, status = 200) {
  const path = platform === 'gemini' && upstream === 'chat'
    ? '/v1beta/openai/chat/completions'
    : pathFor(upstream as Format, model, stream).split('?')[0];
  return { path, model, stream, status };
}

async function checkSuccess(row: Combination, stream: boolean) {
  const { db, schema } = database;
  const { key, first, logs, model } = await fixture(row.platform, 'matrix-answer');
  const response = await send(row.downstream, model, key.key, stream);
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(primary.requests).toMatchObject([expectedRequest(row, 'matrix-answer', stream)]);
  expect(response.headers.get('content-type')).toContain(stream ? 'text/event-stream' : 'application/json');
  expect((stream ? streamContent : content)(row.downstream, raw), raw).toBe('ok matrix-answer');
  await vi.waitFor(async () => {
    const attempts = await logs();
    expect(attempts).toMatchObject([{
      downstreamApiKeyId: key.id, channelId: first, status: 'success', terminationReason: 'completed',
      isStream: stream, promptTokens: 3, completionTokens: 1, totalTokens: 4,
    }]);
    const log = attempts[0];
    expect(parseProxyLogMessageMeta(log.errorMessage ?? '').usageSource).toBe('upstream');
    expect(log.estimatedCost).toBeCloseTo(0.000008, 10);
    expect(JSON.parse(log.billingDetails!)).toMatchObject({
      usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
      breakdown: { totalCost: log.estimatedCost },
    });
    const saved = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, key.id)).get();
    expect(saved).toMatchObject({ usedRequests: 1, usedCost: log.estimatedCost });
  }, { interval: 10 });
}

it.each(gateways)('routes chat through $platform to $upstream', (row) => checkSuccess(row, false));

describe.each(matrix)('$downstream via $platform to $upstream', (row) => {
  it.each([false, true])('returns content and bills once (stream=%s)', (stream) => checkSuccess(row, stream));

  it('propagates a client abort to the upstream socket', async () => {
    const { model, key, first, logs } = await fixture(row.platform, 'mock-hold');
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
        ...expectedRequest(row, 'mock-hold', true), aborted: true,
      }]);
      expect(await logs()).toMatchObject([{ channelId: first, status: 'failed', terminationReason: 'client_abort' }]);
    }, { interval: 10, timeout: 2000 });
  });

  it.each([429, 500])('switches to a second channel after HTTP %i', async (status) => {
    const source = 'mock-' + status;
    const { model, key, first, second, logs } = await fixture(row.platform, source, true);
    const response = await send(row.downstream, model, key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(200);
    expect(content(row.downstream, raw)).toBe('ok recovered');
    // 500 可能先在同站降级；429 则直接换通道。
    const paths = status === 500 && row.platform === 'openai'
      ? ['/v1/responses', '/v1/chat/completions', '/v1/messages']
      : status === 500 && row.platform === 'new-api'
        ? ['/v1/chat/completions', '/v1/messages', '/v1/responses']
        : [expectedRequest(row, source, false).path];
    expect(primary.requests).toMatchObject(paths.map((path) => ({ path, model: source, status, stream: false })));
    expect(backup.requests).toMatchObject([expectedRequest(row, 'recovered', false)]);
    await vi.waitFor(async () => {
      expect(await logs()).toMatchObject([
        // Gemini 汇总同站端点尝试，其余协议逐端点落库。
        ...(row.downstream === 'gemini' ? [source] : paths).map(() => ({
          channelId: first, httpStatus: status, terminationReason: 'upstream_error', retryCount: 0,
        })),
        { channelId: second, httpStatus: 200, status: 'success', retryCount: 1 },
      ]);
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

it.each([
  ...matrix,
  { downstream: 'chat' as const, platform: 'gemini', upstream: 'gemini' },
  { downstream: 'chat' as const, platform: 'new-api', upstream: 'chat', source: 'mock-500-midstream-untyped' },
])('terminates an interrupted $downstream stream via $upstream with an error', async (row) => {
  const source = 'source' in row ? row.source : 'mock-500-midstream';
  const { model, key, first, logs } = await fixture(row.platform, source);
  const nativeGeminiChat = row.downstream === 'chat' && row.upstream === 'gemini';
  if (nativeGeminiChat) {
    // 本地 Fake 仅监听 HTTP。仅在构建原生请求时省略可选的 HTTPS 站点地址。
    const builder = await import('../../services/upstreamRequestBuilder.js');
    const build = builder.buildUpstreamEndpointRequest;
    const spy = vi.spyOn(builder, 'buildUpstreamEndpointRequest')
      .mockImplementationOnce((input) => build({ ...input, siteUrl: undefined }));
    onTestFinished(() => { spy.mockRestore(); });
  }
  const response = await send(row.downstream, model, key.key, true, { toolHistory: nativeGeminiChat });
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(primary.requests).toMatchObject([expectedRequest(row, source, true)]);
  expect(raw).toContain('partial');
  const events = frames(raw);
  const last = events.filter((event) => event !== '[DONE]').at(-1);
  if (row.downstream === 'chat') {
    expect(events.slice(-2)).toMatchObject([
      { choices: [{ index: 0, delta: {}, finish_reason: 'error' }] }, '[DONE]',
    ]);
    expect(events.filter((event) => event === '[DONE]')).toHaveLength(1);
    expect(events.flatMap((event) => event.choices ?? []).filter((choice) => choice.finish_reason)).toHaveLength(1);
  } else if (row.downstream === 'responses') {
    expect(last.type).toBe('response.failed');
    expect(raw).not.toContain('response.completed');
  } else {
    expect(last.error.message).toContain('mock stream interrupted');
    if (row.downstream === 'messages') expect(last.type).toBe('error');
    expect(raw).not.toMatch(/message_stop|"finishReason":"STOP"/);
  }

  const [log] = await vi.waitFor(async () => {
    const attempts = await logs();
    expect(attempts).toMatchObject([{ channelId: first, status: 'failed', terminationReason: 'upstream_error' }]);
    return attempts;
  }, { interval: 10 });
  if (row.downstream === 'chat') {
    const { db, schema } = database;
    const channel = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, first)).get();
    expect(channel).toMatchObject({ failCount: 1, successCount: 0 });
    expect(log.errorMessage).toContain('mock stream interrupted');
    // 只有 Messages 在中断前的 message_start 中报告了输入用量。
    const metered = row.upstream === 'messages';
    expect(log).toMatchObject(metered
      ? { promptTokens: 3, completionTokens: 0, totalTokens: 3, estimatedCost: 0.000006 }
      : { promptTokens: null, completionTokens: null, totalTokens: null, estimatedCost: null });
    const saved = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, key.id)).get();
    expect(saved?.usedCost).toBeCloseTo(metered ? 0.000006 : 0, 10);
  }
});
