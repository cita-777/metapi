import { clientRequest, sendClient } from '../../../../test/fixtures/clients/index.mjs';
import codex from '../../../../test/fixtures/clients/codex.json' with { type: 'json' };
import { downstreamFormats as formats, downstreamPath, useProxyConformance, type DownstreamFormat } from '../../test-fixtures/proxyConformance.js';
import { createHash } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { gzipSync, zstdCompressSync } from 'node:zlib';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { afterAll, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import { createRouteApp } from '../../test-fixtures/tempDb.js';
import { withConfig } from '../../test-fixtures/withConfig.js';

const harness = useProxyConformance();
const upstream = Fastify({ forceCloseConnections: true });
const sent: Array<{ url: string; headers: Record<string, unknown>; rawHeaders: string[]; bytes: Buffer }> = [];
let url: string;
let firstError: { status: number; message: string; usageMetadata?: { totalTokenCount: number } } | undefined;
let pauseRetry: (() => Promise<void>) | undefined;
let rejectedFields: string[] = [];
const model = 'fixture-model';
const partialGeminiStream = 'data: ' + JSON.stringify({
  candidates: [{ content: { parts: [{ text: '首段' }] } }],
  usageMetadata: { promptTokenCount: 3, candidatesTokenCount: 1, totalTokenCount: 4 },
}) + '\n\n';
const platforms = { chat: 'new-api', messages: 'claude', responses: 'openai', gemini: 'gemini' };
const hash = (body: Buffer | string) => createHash('sha256').update(body).digest('hex');

beforeAll(async () => {
  upstream.removeContentTypeParser('application/json');
  upstream.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_request, body, done) => done(null, body));
  upstream.get('/api/pricing', async () => ({
    data: [model, 'target'].map((model_name) => ({ model_name, model_ratio: 1, completion_ratio: 1 })),
  }));
  upstream.get('/*', async () => ({ data: [] }));
  upstream.post('/*', async (request, reply) => {
    sent.push({ url: request.url, headers: request.headers, rawHeaders: request.raw.rawHeaders, bytes: request.body as Buffer });
    if (sent.length === 1 && firstError?.status === 307) return reply.redirect('/again', 307);
    if (sent.length === 1 && firstError) return reply.code(firstError.status).send({
      error: { message: firstError.message }, usageMetadata: firstError.usageMetadata,
    });
    if (sent.length === 2 && pauseRetry) await pauseRetry();
    if (rejectedFields.length) {
      const body = JSON.parse((request.body as Buffer).toString());
      const field = rejectedFields.find((name) => Object.hasOwn(body, name));
      if (field) return reply.code(400).send({ error: { message: 'Unsupported parameter: ' + field } });
    }
    if (request.url.includes('count_tokens')) return { input_tokens: 9 };
    if (request.url.includes('countTokens')) return { totalTokens: 9 };
    if (request.url.includes(':streamGenerateContent')) return reply.type('text/event-stream').send(partialGeminiStream);
    if (request.url.includes(':generateContent')) return { candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }] };
    if (request.url.includes('/messages')) return { type: 'message', role: 'assistant', content: [{ type: 'text', text: 'ok' }], stop_reason: 'end_turn' };
    if (request.url.includes('/responses')) return {
      id: 'resp_test', object: 'response', status: 'completed',
      output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'ok' }] }],
      usage: { input_tokens: 3, output_tokens: 1, total_tokens: 4 },
    };
    return { choices: [{ message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }] };
  });
  url = await upstream.listen({ host: '127.0.0.1', port: 0 });
});
beforeEach(() => { sent.length = 0; firstError = undefined; pauseRetry = undefined; rejectedFields = []; });
afterAll(() => upstream.close());

function sample(format: DownstreamFormat, followUp = false) {
  const name = {
    chat: ['chat', 'chatHistory'], responses: ['responses', 'responsesCustomHistory'],
    messages: ['messagesThinking', 'messagesHistory'], gemini: ['gemini', 'geminiHistory'],
  }[format][followUp ? 1 : 0];
  const { body } = clientRequest(name, model);
  // 用等价的 JSON 空白及转义验证原文字节。请求内容来自 SDK，不自行构造签名或加密数据。
  return ' \n' + JSON.stringify(body, null, 2)
    .replace('"model": "', '"mo\\u0064el" : "')
    .replace('Reply only OK', '\\u0052eply only OK') + '\r\n ';
}

function fixture(format: DownstreamFormat, preserveOriginalContent = true, sourceModel = model, platform = platforms[format]) {
  return harness.fixture(platform, [{ url, sourceModel, preserveOriginalContent }], model);
}

async function post(key: string, path: string, text: string, encoding = '', extra: Record<string, string> = {}) {
  const response = await fetch(harness.address + path, {
    method: 'POST',
    headers: {
      'content-type': 'application/json', authorization: 'Bearer ' + key, 'user-agent': 'test-client',
      cookie: 'private-cookie', 'x-metapi-private': 'private-header', 'x-stainless-api-key': 'private-credential',
      'x-stainless-lang': 'js', accept: 'application/json', ...(encoding ? { 'content-encoding': encoding } : {}), ...extra,
    },
    body: encoding === 'gzip' ? gzipSync(text) : encoding === 'zstd' ? zstdCompressSync(text) : text,
  });
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  return raw;
}

it.each([
  ['new-api', 'gemini', ''], ['new-api', 'geminiStream', '/gateway/v1'],
  ['sub2api', 'gemini', ''], ['sub2api', 'geminiStream', '/gateway/v1'], ['sub2api', 'countGemini', '/gateway/v1'],
] as const)('%s 开启原文转发后直接收到 %s，站点路径 %s', async (platform, name, suffix) => {
  const { key } = await harness.fixture(platform, [
    { url: url + suffix, sourceModel: model, preserveOriginalContent: true },
  ], model);
  const request = clientRequest(name, model, key.key);
  const response = await sendClient(harness.address, request);
  await response.text();
  expect(response.status).toBe(200);
  const prefix = suffix ? '/gateway' : '';
  expect(sent).toMatchObject([{ url: prefix + request.path, headers: { 'x-goog-api-key': 'fake' } }]);
  expect(sent[0].bytes.toString()).toBe(JSON.stringify(request.body));
});

const groupMismatch = 'API key group platform is not gemini';
it.each([
  ['new-api', 404, 'endpoint not found', false, false, true],
  ['new-api', 404, 'endpoint not found', true, false, false],
  ['new-api', 404, 'endpoint not found', false, true, false],
  ['new-api', 404, 'model not found', false, false, false],
  ['new-api', 429, 'rate limited', false, false, false],
  ['sub2api', 400, groupMismatch, false, false, true],
  ['sub2api', 400, groupMismatch, true, false, false],
  ['sub2api', 400, groupMismatch, false, true, false],
  ['new-api', 400, groupMismatch, false, false, false],
] as const)('%s Gemini 原生端点返回 %s %s，禁用回退 %s，用量 %s，转兼容端点 %s', async (platform, status, message, disabled, metered, fallback) => {
  withConfig({ disableCrossProtocolFallback: disabled });
  const primary = { url, sourceModel: model, preserveOriginalContent: true };
  const { key, logs } = await harness.fixture(platform, metered
    ? [primary, { ...primary, url: url + '/backup' }]
    : [primary], model);
  firstError = { status, message, usageMetadata: metered ? { totalTokenCount: 4 } : undefined };
  const request = clientRequest('gemini', model, key.key);
  const response = await sendClient(harness.address, request);
  await response.text();
  expect(response.status).toBe(fallback ? 200 : status);
  expect(sent.map(item => item.url)).toEqual(fallback ? [request.path, '/v1/chat/completions'] : [request.path]);
  await vi.waitFor(async () => expect(await logs()).toHaveLength(1));
  if (metered) expect((await logs())[0].totalTokens).toBe(4);
});

it('Gemini 转换前命中站点改写时仍应用改写', async () => {
  const { normalizePayloadRulesConfig } = await import('../../services/payloadRules.js');
  withConfig({ payloadRules: normalizePayloadRulesConfig({
    override: [{ models: [{ name: model }], params: { temperature: 0.5 } }],
  }) });
  const { key } = await fixture('gemini', true, model, 'new-api');
  const response = await sendClient(harness.address, clientRequest('gemini', model, key.key));
  await response.text();
  expect(sent.map(item => item.url)).toEqual(['/v1/chat/completions']);
  expect(JSON.parse(sent[0].bytes.toString())).toHaveProperty('temperature', 0.5);
});

it.each(formats)('%s 保留原文时，回环上游收到与客户端直连相同的 HTTP 请求', async (format) => {
  const { key } = await fixture(format);
  for (const [base, token] of [[url, 'fake'], [harness.address, key.key]]) {
    const response = await sendClient(base, clientRequest(format, model, token));
    await response.text();
    expect(response.status).toBe(200);
  }
  expect(sent).toHaveLength(2);
  expect(sent[1]).toEqual(sent[0]);
});

it.each(formats)('%s 关闭时沿用既有序列化结果', async (format) => {
  const { key } = await fixture(format, false);
  const original = sample(format);
  await post(key.key, downstreamPath(format, model, false), original);
  expect(sent).toHaveLength(1);
  const expected = JSON.parse(original);
  if (format === 'responses') {
    expected.input = [{ type: 'message', role: 'user', content: [{ type: 'input_text', text: expected.input }] }];
    expected.include = ['reasoning.encrypted_content'];
  } else if (format === 'messages') {
    delete expected.thinking.display;
    expected.stream = false;
  }
  const text = sent[0].bytes.toString();
  expect(text).not.toBe(original);
  expect(JSON.parse(text)).toEqual(expected);
});

it('上游重定向不会把同一份 Messages 正文再提交到另一个路径', async () => {
  const { key } = await fixture('messages');
  firstError = { status: 307, message: 'redirect' };
  const request = clientRequest('messages', model, key.key);
  const response = await sendClient(harness.address, request);
  await response.text();
  expect(sent.map(item => item.url)).toEqual([request.path]);
  expect(response.status).toBe(307);
  expect(response.headers.has('location')).toBe(false);
});

it('管理接口开启保留原文后，下一次请求立即原样发送', async () => {
  const { key } = await fixture('messages', false);
  const { mayHaveOriginalContentSite } = await import('../../services/originalContentSites.js');
  const admin = await createRouteApp((await import('../../routes/api/adminHttp.js')).adminHttpRoutes);
  const [site] = (await admin.inject({ url: '/api/sites' })).json();
  const text = sample('messages');
  await post(key.key, '/v1/messages', text);
  expect(sent[0].bytes.toString()).not.toBe(text);
  await vi.waitFor(() => expect(mayHaveOriginalContentSite()).toBe(false));

  const saved = await admin.inject({
    method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', preserveOriginalContent: true },
  });
  expect(saved.statusCode).toBe(200);
  await post(key.key, '/v1/messages', text);
  expect(sent[1].bytes.toString()).toBe(text);
});

it.each([
  ['chat', 'chat'], ['messages', 'messages'], ['messages', 'countMessages'],
  ['responses', 'responses'], ['responses', 'compact'], ['gemini', 'gemini'], ['gemini', 'countGemini'],
] as const)('%s 的 %s 原样转发保留常规客户端标识，并按协议隔离请求头', async (format, name) => {
  const { path, body } = clientRequest(name, model);
  const common = { 'user-agent': 'claude-cli/9.9.9', accept: 'application/json', 'accept-language': 'zh-CN' };
  const chat = {
    'openai-beta': 'client-beta', originator: 'client', 'conversation-id': 'conversation', conversation_id: 'conversation-2',
    'session-id': 'session', session_id: 'session-2', 'x-codex-beta-features': 'features',
    'x-codex-turn-metadata': 'metadata', 'x-codex-turn-state': 'state',
  };
  const messages = {
    'x-app': 'fixture-cli', 'anthropic-version': '2024-01-01', 'anthropic-client-platform': 'client-platform',
    'x-claude-remote-session-id': 'remote-session', 'x-claude-code-session-id': 'code-session',
  };
  const responses = {
    'openai-organization': 'org', 'openai-project': 'project', 'openai-client-feature': 'feature',
    'x-openai-client-version': 'client-version', 'chatgpt-client-platform': 'platform',
    'thread-id': 'thread', 'x-client-request-id': 'request', 'x-codex-window-id': 'window',
    'x-codex-parent-thread-id': 'parent', 'x-openai-subagent': 'review',
  };
  const codex = {
    version: '9.9.9', 'x-responsesapi-include-timing-metrics': 'true',
    'x-codex-exclude': 'exclude', 'x-codex-exclude-stream-fields': 'fields',
  };
  const sdk = { 'x-stainless-lang': 'typescript', 'x-stainless-client-platform': 'sdk-platform' };
  const gemini = { 'x-goog-api-client': 'fixture-sdk/9' };
  const client = {
    ...common, ...chat, ...messages, ...responses, ...codex, ...sdk, ...gemini, 'anthropic-beta': 'fixture-beta',
    'x-goog-user-project': 'private-billing', 'x-codex-unlisted': 'private-unlisted',
    'x-claude-auth-token': 'private-credential', 'anthropic-forwarded-for': 'private-source',
    'openai-api-key': 'private-credential', 'x-openai-real-ip': 'private-source',
    'chatgpt-connecting-ip': 'private-source', 'x-stainless-forwarded': 'private-source',
  };
  const text = JSON.stringify(body, null, 2);
  for (const enabled of [false, true]) {
    const { key } = await fixture(format, enabled, model, format === 'gemini' ? 'gemini' : 'new-api');
    await post(key.key, path, text, '', client);
  }
  expect(sent.map((item) => new URL(item.url, url).pathname)).toEqual([path, path]);
  const [regular, original] = sent;
  expect(hash(original.bytes)).toBe(hash(text));

  const expected = {
    chat: { ...common, ...chat, ...sdk },
    messages: { ...common, ...messages, ...sdk, 'anthropic-beta': 'fixture-beta' },
    responses: { ...common, ...chat, ...responses, ...sdk, ...codex },
    gemini: { ...common, ...gemini },
  }[format];
  const clientFields = (headers: Record<string, unknown>) => Object.fromEntries(
    Object.entries(headers).filter(([name]) => Object.hasOwn(client, name)),
  );
  if (format === 'chat') expect(clientFields(regular.headers)).toEqual({ ...common, ...chat });
  if (format === 'messages') expect(regular.headers).toMatchObject({ ...messages, 'x-stainless-lang': sdk['x-stainless-lang'] });
  if (format === 'responses') expect(regular.headers).toMatchObject({ ...responses, ...sdk, ...chat });
  if (format === 'gemini') expect(regular.headers).not.toHaveProperty('x-goog-api-client');
  expect(clientFields(original.headers)).toEqual(expected);
  expect(JSON.stringify(sent.map((item) => [item.url, item.headers]))).not.toMatch(/fixture-matrix-|private-/);
});

it.each([false, true])('Gemini 直发仅带站点网关凭据和上游 Key，保留原文 %s', async (preserve) => {
  const { db, schema } = await import('../../db/index.js');
  const { key } = await fixture('gemini', preserve);
  await db.update(schema.sites).set({
    customHeaders: JSON.stringify({ Authorization: 'Bearer gateway', 'x-api-key': 'gateway' }),
  }).run();
  const path = downstreamPath('gemini', model, false);
  await post(key.key, path + '?key=private-query', sample('gemini'), '', {
    'x-goog-api-key': 'private-google', 'x-api-key': 'private-api',
  });
  expect(sent[0].url).toBe(path);
  expect(sent[0].headers).toMatchObject({
    authorization: 'Bearer gateway', 'x-api-key': 'gateway', 'x-goog-api-key': 'fake',
  });
  expect(JSON.stringify(sent[0].headers)).not.toMatch(/fixture-matrix-|private-/);
});

it.each(formats)('%s 两轮对话、gzip 和 zstd 到达上游的解压正文逐字节相同', async (format) => {
  const { key, logs } = await fixture(format);
  const path = downstreamPath(format, model, false) + (format === 'messages' ? '?beta=true' : format === 'gemini' ? '?key=' + key.key : '');
  const extra: Record<string, string> = format === 'messages' ? { 'anthropic-beta': 'test-beta', 'x-app': 'test-app' }
    : format === 'responses' ? { 'x-codex-exclude': 'test', 'x-codex-exclude-stream-fields': 'field', 'thread-id': 'test-thread' }
    : format === 'gemini' ? { 'x-goog-api-client': 'sdk/9' } : {};
  for (const followUp of [false, true]) {
    const text = sample(format, followUp);
    for (const encoding of ['', 'gzip', 'zstd']) {
      await post(key.key, path, text, encoding, extra);
      const { bytes, headers, url: target } = sent.at(-1)!;
      expect(hash(bytes)).toBe(hash(text));
      expect(headers).toMatchObject({ ...extra, 'user-agent': 'test-client',
        accept: 'application/json', 'content-length': String(Buffer.byteLength(text)) });
      expect(headers['x-stainless-lang']).toBe(format === 'gemini' ? undefined : 'js');
      expect(headers['content-encoding']).toBeUndefined();
      expect(JSON.stringify([target, headers, bytes.toString()])).not.toMatch(/fixture-matrix-|private-/);
      if (format === 'messages') {
        expect(target).toBe('/v1/messages?beta=true');
        expect(headers).toMatchObject({ 'x-api-key': 'fake', 'anthropic-version': '2023-06-01' });
        expect(headers).not.toHaveProperty('x-stainless-os');
      } else if (format === 'gemini') {
        expect(new URL(target, url).searchParams.has('key')).toBe(false);
        expect(headers['x-goog-api-key']).toBe('fake');
        expect(headers.authorization).toBeUndefined();
      } else expect(headers.authorization).toBe('Bearer fake');
    }
  }
  expect(sent).toHaveLength(6);
  expect(parseProxyLogMetadata((await logs())[0].errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: 'original' }]);
});

it.each(formats)('%s 映射只改变目标模型，不改其他字节', async (format) => {
  const { key } = await fixture(format, true, 'upstream-model');
  const text = sample(format, true);
  await post(key.key, downstreamPath(format, model, false), text);
  expect(hash(sent[0].bytes)).toBe(hash(text.replace(' : "fixture-model"', ' : "upstream-model"')));
  if (format === 'gemini') expect(sent[0].url).toContain('/upstream-model:generateContent');
});

it.each(formats)('%s 流式请求保留客户端提交的用量选项和其他字节', async (format) => {
  const bodies: string[] = [];
  const mock = await startMockUpstream({ models: [model], onJsonBody: (text: string) => bodies.push(text) });
  try {
    const { key, logs } = await harness.fixture(platforms[format], [
      { url: mock.url, sourceModel: model, preserveOriginalContent: true },
    ], model);
    const names = format === 'chat' ? ['chatStream', 'chatUsage'] : [format + 'Stream'];
    const inputs = names.map((name) => JSON.stringify(clientRequest(name, model).body, null, 2));
    for (const body of inputs) await post(key.key, downstreamPath(format, model, true), body);
    expect(bodies.map(hash)).toEqual(inputs.map(hash));
    await vi.waitFor(async () => {
      const rows = await logs();
      expect(rows.map((row) => row.totalTokens)).toEqual(format === 'chat' ? [null, 4] : [4]);
    });
  } finally {
    await mock.close();
  }
});

it.each([
  [model, 'original'],
  ['upstream-model', 'model'],
] as const)('Gemini 流缺少 finishReason 时记失败，模型 %s 保留请求处理方式 %s', async (target, requestBody) => {
  const { key, logs } = await fixture('gemini', true, target);
  const text = sample('gemini');
  const raw = await post(key.key, downstreamPath('gemini', model, true), text);
  expect(raw).toBe(partialGeminiStream);
  expect(sent).toHaveLength(1);
  expect(new URL(sent[0].url, url).pathname).toBe('/v1beta/models/' + target + ':streamGenerateContent');
  expect(hash(sent[0].bytes)).toBe(hash(text));
  await vi.waitFor(async () => expect(await logs()).toHaveLength(1));
  const [log] = await logs();
  expect(log).toMatchObject({
    status: 'failed', httpStatus: 502, terminationReason: 'upstream_error', isStream: true, retryCount: 0, totalTokens: 4,
  });
  expect(log.errorMessage).toContain('finishReason');
  expect(parseProxyLogMetadata(log.errorMessage!).protocol).toMatchObject({
    upstreamTransport: 'sse', downstreamTransport: 'sse', streamEndReason: 'upstream_error',
    dispatchCount: 1, dispatches: [{ endpoint: ':streamGenerateContent', requestBody }],
  });
});

it('Chat 流没有用量时不补参数，不增加计费', async () => {
  const name = 'mock-no-usage';
  const bodies: string[] = [];
  const mock = await startMockUpstream({ models: [name], onJsonBody: (text: string) => bodies.push(text) });
  try {
    const { key, logs } = await harness.fixture('new-api', [
      { url: mock.url, sourceModel: name, preserveOriginalContent: true },
    ], name);
    const text = JSON.stringify(clientRequest('chatUsage', name).body, null, 2);
    await post(key.key, '/v1/chat/completions', text);
    expect(bodies).toEqual([text]);
    await vi.waitFor(async () => {
      expect(await logs()).toMatchObject([{
        status: 'success', totalTokens: null, estimatedCost: null, errorMessage: expect.stringContaining('[usage:unknown]'),
      }]);
    });
  } finally {
    await mock.close();
  }
});

it('普通 Sub2API 的非流式 Responses 仅在开启保留原文后沿用客户端的流式选择', async () => {
  const { path, body } = clientRequest('responses', model);
  const source = JSON.stringify(body);
  for (const enabled of [false, true]) {
    const { key } = await fixture('responses', enabled, model, 'sub2api');
    await post(key.key, path, source);
  }
  expect(JSON.parse(sent[0].bytes.toString())).toMatchObject({ stream: true, store: false });
  expect(sent[1].bytes.toString()).toBe(source);
});

it.each([
  ['sub2api', { store: false }, 'policy'],
  ['sub2api', {}, 'original'],
  ['codex', { store: true }, 'policy'],
  ['codex', {}, 'original'],
  ['openai', { stream: false }, 'policy'],
  ['openai', { stream_options: { include_usage: true } }, 'policy'],
  ['openai', { store: true }, 'original'],
] as const)('%s compact 收到 %o 时按 %s 发送并遵守站点的 Accept 要求', async (platform, fields, mode) => {
  const { key, logs } = await fixture('responses', true, model, platform);
  const text = JSON.stringify({ ...clientRequest('compact', model).body, ...fields }, null, 2);
  await post(key.key, '/v1/responses/compact', text, '', { accept: 'text/event-stream' });
  expect(sent).toHaveLength(1);
  const [{ bytes, headers }] = sent;
  expect(headers.accept).toBe(platform === 'openai' ? 'text/event-stream' : 'application/json');
  if (mode === 'original') expect(bytes.toString()).toBe(text);
  else {
    const body = JSON.parse(bytes.toString());
    for (const field of Object.keys(fields)) expect(body).not.toHaveProperty(field);
  }
  expect(parseProxyLogMetadata((await logs())[0].errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: mode }]);
});

it.each([
  ['sub2api', false, 'original'],
  ['sub2api', true, 'original'],
  ['sub2api', undefined, 'original'],
  ['codex', false, 'original'],
  ['codex', true, 'policy'],
  ['codex', undefined, 'policy'],
  ['openai', true, 'original'],
] as const)('%s 普通 Responses 收到 store=%s 时按 %s 发送', async (platform, store, mode) => {
  const { key, logs } = await fixture('responses', true, model, platform);
  const { path, body } = clientRequest('responsesStream', model);
  const text = JSON.stringify({ ...body, store }, null, 2);
  await post(key.key, path, text);
  expect(sent).toHaveLength(1);
  if (mode === 'original') expect(sent[0].bytes.toString()).toBe(text);
  else expect(JSON.parse(sent[0].bytes.toString())).toHaveProperty('store', false);
  await vi.waitFor(async () => expect(await logs()).toHaveLength(1));
  expect(parseProxyLogMetadata((await logs())[0].errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: mode }]);
});

// fetch 会自行重建 Connection，逐跳字段测试要让服务端收到客户端指定的值。
function postResponses(key: string, body: string | Buffer, headers: Record<string, string>) {
  return new Promise<void>((resolve, reject) => {
    const req = httpRequest(harness.address + '/v1/responses', {
      method: 'POST', headers: {
        'content-type': 'application/json', authorization: 'Bearer ' + key, cookie: 'private-cookie', ...headers,
      },
    }, (response) => {
      response.on('end', () => response.statusCode === 200 ? resolve() : reject(new Error(String(response.statusCode))));
      response.resume();
    });
    req.on('error', reject);
    req.end(body);
  });
}

it.each(['匹配', '压缩', '不同账号', '未提供账号', '逐跳字段', '关闭'] as const)('Codex 登录通道的 HTTP 原文转发检查账号（%s）', async mode => {
  const { db, schema } = await import('../../db/index.js');
  const { key } = await fixture('responses', mode !== '关闭', model, 'codex');
  await db.update(schema.accounts).set({
    oauthProvider: 'codex', oauthAccountKey: 'current',
    extraConfig: JSON.stringify({ oauth: { provider: 'codex', accountId: 'current' } }),
  }).run();
  const text = JSON.stringify({ ...codex, model }, null, 2);
  const compressed = mode === '压缩';
  const source = compressed ? zstdCompressSync(text) : Buffer.from(text);
  await postResponses(key.key, source, {
    ...(compressed ? { 'content-encoding': 'zstd' } : {}),
    ...(mode === '未提供账号' ? {} : { 'chatgpt-account-id': mode === '不同账号' ? 'other' : 'current' }),
    ...(mode === '逐跳字段' ? { connection: 'chatgpt-account-id' } : {}),
    'x-codex-routing-hint': 'hint', 'x-codex-installation-id': 'device',
  });
  expect(sent).toHaveLength(1);
  const [{ headers, bytes }] = sent;
  expect(headers).toMatchObject({ authorization: 'Bearer fake', 'chatgpt-account-id': 'current' });
  expect(headers).not.toHaveProperty('cookie');
  if (mode === '匹配' || compressed) {
    expect(bytes).toEqual(source);
    expect(headers['content-encoding']).toBe(compressed ? 'zstd' : undefined);
    expect(headers).toMatchObject({ 'x-codex-routing-hint': 'hint', 'x-codex-installation-id': 'device' });
  } else {
    expect(bytes.toString()).not.toBe(text);
    expect(headers).not.toHaveProperty('x-codex-routing-hint');
    expect(headers).not.toHaveProperty('x-codex-installation-id');
  }
});

it('账户有 OAuth 身份时使用原凭据流程', async () => {
  const { db, schema } = await import('../../db/index.js');
  for (const enabled of [false, true]) {
    const { key } = await fixture('messages', enabled);
    await db.update(schema.accounts).set({ oauthProvider: 'claude' }).run();
    await post(key.key, '/v1/messages', sample('messages'));
  }
  expect(hash(sent[1].bytes)).toBe(hash(sent[0].bytes));
  expect(hash(sent[1].bytes)).not.toBe(hash(sample('messages')));
});

it('连接指名字段、下游凭据和内部头均不进入上游或日志', async () => {
  withConfig({ proxyDebugTraceEnabled: true, proxyDebugCaptureHeaders: true });
  const { key, logs } = await fixture('responses');
  await postResponses(key.key, sample('responses'), {
    connection: 'close, x-stainless-lang, session-id', 'x-stainless-lang': 'private-lang',
    'session-id': 'private-session', 'x-metapi-test': 'private-header', 'keep-alive': 'private-hop',
  });
  const { db, schema } = await import('../../db/index.js');
  const trace = await db.select().from(schema.proxyDebugTraces).all();
  const attempts = await db.select().from(schema.proxyDebugAttempts).all();
  expect(trace).toHaveLength(1);
  expect(attempts).toHaveLength(1);
  expect(JSON.stringify([trace, attempts, await logs(), sent[0].url, sent[0].headers])).not.toMatch(/fixture-matrix-|private-/);
});

it.each([
  ['messages', '/v1/messages/count_tokens?beta=true'],
  ['responses', '/v1/responses/compact'],
] as const)('%s 同协议的 %s 保留正文和原端点', async (format, path) => {
  const { key } = await fixture(format);
  const text = JSON.stringify(clientRequest(format === 'messages' ? 'countMessages' : 'compact', model).body, null, 2);
  await post(key.key, path, text);
  expect(sent.map((item) => [item.url, hash(item.bytes)])).toEqual([[path, hash(text)]]);
});

it.each([
  ['generateContentRequest', 'models/', 'target'],
  ['generate_content_request', 'models/', 'target'],
  ['generate_content_request', '', 'models/target'],
] as const)('Gemini 计数只替换 %s 的嵌套模型，保留前缀 "%s" 和重复的业务参数', async (field, prefix, mapped) => {
  // REST 的 generateContentRequest 使用 SDK 的生成正文。蛇形字段覆盖兼容入口。
  const generation = clientRequest('geminiLimited', model).body;
  const text = JSON.stringify({ [field]: { model: prefix + model, ...generation } }, null, 2)
    .replace('"model"', '"mo\\u0064el"').replace(': 16', ': 1.6e1');
  const regular = await fixture('gemini', false, mapped);
  const path = '/gemini/v1beta/models/fixture-model:countTokens?fields=a&fields=b&key=private&k%65y=second';
  await post(regular.key.key, path, text, '', { 'x-goog-api-key': 'private-key', 'x-api-key': 'private-token' });
  const { key } = await fixture('gemini', true, mapped);
  await post(key.key, '/gemini/v1beta/models/fixture-model:countTokens?fields=a&fields=b&key=' + key.key + '&token=private', text);
  expect(sent.map((item) => new URL(item.url, url).pathname)).toEqual(Array(2).fill('/v1beta/models/target:countTokens'));
  expect(JSON.parse(sent[0].bytes.toString())).toEqual({ [field]: { model: prefix + 'target', ...generation } });
  for (const request of sent) {
    const target = new URL(request.url, url);
    expect(target.searchParams.getAll('fields')).toEqual(['a', 'b']);
    expect(target.searchParams.has('key')).toBe(false);
    expect(target.searchParams.has('token')).toBe(false);
    expect(request.headers['x-goog-api-key']).toBe('fake');
    expect(request.headers).not.toHaveProperty('authorization');
    expect(request.headers).not.toHaveProperty('x-api-key');
  }
  expect(hash(sent[1].bytes)).toBe(hash(text.replace('fixture-model', 'target')));
});

it.each(['generateContentRequest', 'generate_content_request'])('Gemini 计数为缺少模型的 %s 补上映射后的模型', async (field) => {
  const { key, logs } = await fixture('gemini', true, 'target');
  await post(key.key, '/v1beta/models/fixture-model:countTokens', JSON.stringify({ [field]: { contents: [] } }));
  expect(new URL(sent[0].url, url).pathname).toBe('/v1beta/models/target:countTokens');
  expect(JSON.parse(sent[0].bytes.toString())).toEqual({ [field]: { contents: [], model: 'models/target' } });
  expect(parseProxyLogMetadata((await logs())[0].errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: 'source' }]);
});

it.each([
  '{"generate_content_request":{"model":"old"},"generateContentRequest":{"model":"fixture-model"}}',
  '{"generate_content_request":{},"generate_content_requ\\u0065st":{"model":"fixture-model"}}',
  '{"generate_content_request":{"model":"old","mo\\u0064el":"fixture-model"}}',
  '{"generate_content_request":{"model":123}}',
])('Gemini 计数模型无法唯一定位时使用处理后的正文 %s', async (text) => {
  for (const enabled of [false, true]) {
    const { key } = await fixture('gemini', enabled, 'target');
    await post(key.key, '/v1beta/models/fixture-model:countTokens', text);
  }
  expect(sent.map((item) => new URL(item.url, url).pathname)).toEqual(Array(2).fill('/v1beta/models/target:countTokens'));
  expect(sent[0].bytes.toString()).toContain('target');
  expect(hash(sent[1].bytes)).toBe(hash(sent[0].bytes));
});

it.each([model, 'target'])('compact 原文被拒时先重发已清理的正文，模型为 %s，成功只结算一次', async (target) => {
  const path = '/v1/responses/compact';
  const compact = clientRequest('compact', model).body;
  const text = JSON.stringify({ ...compact, response_format: { type: 'text' } }, null, 2);
  rejectedFields = ['response_format', 'stream'];
  const regular = await fixture('responses', false, target);
  await post(regular.key.key, path, text);
  const normal = JSON.stringify({ ...compact, model: target, include: ['reasoning.encrypted_content'] });
  expect(sent.map((item) => [item.url, item.bytes.toString()])).toEqual([[path, normal]]);

  const current = await fixture('responses', true, target);
  await post(current.key.key, path, text);
  expect(sent.slice(1).map((item) => [item.url, item.bytes.toString()])).toEqual([
    [path, text.replace(model, target)], [path, normal],
  ]);
  await harness.expectBilledOnce(current, {
    channelId: current.channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
  expect(parseProxyLogMetadata((await current.logs())[0].errorMessage!).protocol?.dispatches).toMatchObject([
    { requestBody: target === model ? 'original' : 'model' }, { retryReason: 'body', requestBody: 'retry' },
  ]);
});

it.each([
  ['responses', '/v1/responses/compact', 400, 'Unsupported parameter: response_format', 'body', 'target'],
  ['responses', '/v1/responses', 400, 'Unsupported parameter: metadata', 'body', model],
  ['messages', '/v1/messages', 400, 'messages is required', 'body', model],
  ['chat', '/v1/chat/completions', 415, 'unsupported media type', 'media_type', model],
] as const)('%s 原文被拒后 %s 首次重发超时，停止兼容重试并记录失败', async (format, path, status, message, retryReason, target) => {
  withConfig({
    proxyFirstByteTimeoutSec: 1, proxyMaxChannelAttempts: 1, disableCrossProtocolFallback: true, proxyDebugTraceEnabled: true,
  });
  const { key, logs, channelIds } = await fixture(format, true, target);
  const text = format === 'responses'
    ? JSON.stringify({ ...clientRequest(path.endsWith('/compact') ? 'compact' : 'responses', model).body, metadata: { tag: 'test' }, response_format: { type: 'text' } })
    : sample(format);
  firstError = { status, message };
  const arrived = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  pauseRetry = () => { arrived.resolve(); return resume.promise; };
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  const pending = fetch(harness.address + path, {
    method: 'POST', headers: { authorization: 'Bearer ' + key.key, 'content-type': 'application/json', 'user-agent': 'test-client' },
    body: text,
  });
  try {
    await Promise.race([arrived.promise, pending]);
    await vi.advanceTimersByTimeAsync(1000);
  } finally {
    vi.useRealTimers();
    resume.resolve();
  }
  const response = await pending;
  expect(response.status, await response.text()).toBe(408);
  expect(sent.map((item) => item.url)).toEqual([path, path]);
  const attempts = await logs();
  expect(attempts).toMatchObject([{ status: 'failed', terminationReason: 'timeout', httpStatus: 408 }]);
  expect(parseProxyLogMetadata(attempts[0].errorMessage!).protocol?.dispatches).toMatchObject([
    { requestBody: target === model ? 'original' : 'model' }, { retryReason, requestBody: 'retry' },
  ]);
  const { db, schema } = await import('../../db/index.js');
  const trace = await db.select().from(schema.proxyDebugTraces).where(eq(schema.proxyDebugTraces.downstreamApiKeyId, key.id)).get();
  expect(await db.select().from(schema.proxyDebugAttempts).where(eq(schema.proxyDebugAttempts.traceId, trace!.id)).all())
    .toMatchObject([{ responseStatus: 408, recoverApplied: true, rawErrorText: expect.stringContaining('first byte timeout') }]);
  expect(await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channelIds[0])).get())
    .toMatchObject({ successCount: 0, failCount: 1 });
});

it.each([
  ['/v1/responses/compact', true],
  ['/v1/responses/compact', false],
  ['/v1/responses', true],
] as const)('%s 按既有候选恢复，仅 compact 原文有差异时先发处理后的正文，含额外字段 %s', async (path, extra) => {
  rejectedFields = ['metadata', 'response_format'];
  const compact = path.endsWith('/compact');
  const { input } = clientRequest('compact', model).body;
  const base = { model, input, ...(!compact && { stream: false }), include: ['reasoning.encrypted_content'] };
  const body = { ...base, metadata: { test: '1' } };
  const text = JSON.stringify({ ...body, ...(extra && { response_format: { type: 'text' } }) }, null, 2);
  const normal = JSON.stringify(body);
  const candidate = JSON.stringify(base);
  for (const enabled of [false, true]) {
    sent.length = 0;
    const { key } = await fixture('responses', enabled);
    await post(key.key, path, text);
    const expected = enabled ? [text, ...(compact && extra ? [normal] : []), candidate] : [normal, candidate];
    expect(sent.map((item) => [item.url, item.bytes.toString()])).toEqual(expected.map((bytes) => [path, bytes]));
  }
});

it('compact 原文收到不符合兼容重发条件的 400 时不重发', async () => {
  const { key } = await fixture('responses');
  const path = '/v1/responses/compact';
  const compact = clientRequest('compact', model).body;
  const text = JSON.stringify({ ...compact, response_format: { type: 'text' } }, null, 2);
  firstError = { status: 400, message: 'authentication failed' };
  const response = await fetch(harness.address + path, {
    method: 'POST', headers: { authorization: 'Bearer ' + key.key, 'content-type': 'application/json' }, body: text,
  });
  expect(response.status, await response.text()).toBe(400);
  expect(sent.map((item) => [item.url, item.bytes.toString()])).toEqual([[path, text]]);
});

it('原样请求 400 后按原规则规范化重发，记录两种处理方式', async () => {
  const { key, logs } = await fixture('messages');
  firstError = { status: 400, message: 'messages is required' };
  const text = sample('messages');
  await post(key.key, '/v1/messages?beta=true', text);
  expect(sent.map((item) => item.url)).toEqual(['/v1/messages?beta=true', '/v1/messages']);
  expect(hash(sent[0].bytes)).toBe(hash(text));
  expect(JSON.parse(sent[1].bytes.toString()).thinking).not.toHaveProperty('display');
  expect(parseProxyLogMetadata((await logs())[0].errorMessage!).protocol?.dispatches).toMatchObject([
    { requestBody: 'original' }, { retryReason: 'body', requestBody: 'retry' },
  ]);
});

it('Responses 换到 Chat 后使用转换结果，保留真实的端点和发送次数', async () => {
  const { key, logs } = await fixture('responses');
  firstError = { status: 503, message: 'upstream unavailable' };
  const text = sample('responses');
  await post(key.key, '/v1/responses', text);
  expect(hash(sent[0].bytes)).toBe(hash(text));
  expect(sent[1].url).toBe('/v1/chat/completions');
  expect(JSON.parse(sent[1].bytes.toString())).toHaveProperty('messages');
  expect((await logs()).map((log) => parseProxyLogMetadata(log.errorMessage!).protocol)).toMatchObject([
    { dispatchCount: 1, dispatches: [{ requestBody: 'original' }] },
    { dispatchCount: 1, dispatches: [{ requestBody: 'protocol' }] },
  ]);
});

it.each([true, false])('切换通道时重新判断站点开关和模型，首站开关为 %s', async (enabled) => {
  withConfig({ disableCrossProtocolFallback: true });
  const { key } = await harness.fixture('new-api', [
    { url, sourceModel: model, preserveOriginalContent: enabled },
    { url: url + '/backup', sourceModel: 'secondary', preserveOriginalContent: !enabled },
  ], model);
  firstError = { status: 503, message: 'upstream unavailable' };
  const text = sample('chat');
  await post(key.key, '/v1/chat/completions', text);
  expect(sent.map((item) => item.url)).toEqual(['/v1/chat/completions', '/backup/v1/chat/completions']);
  for (const [index, name] of [model, 'secondary'].entries()) {
    const actual = sent[index].bytes.toString();
    const mapped = text.replace(' : "fixture-model"', ' : "' + name + '"');
    if (enabled === (index === 0)) expect(actual).toBe(mapped);
    else {
      expect(actual).not.toBe(mapped);
      expect(JSON.parse(actual)).toEqual({ ...JSON.parse(text), model: name, stream: false });
    }
  }
});

it.each([
  ['chat', '/v1/chat/completions'],
  ['responses', '/v1/responses'],
  ['responses', '/v1/responses/compact'],
] as const)('%s 在 %s 规范化或过滤服务等级时走改写规则，未改变时保留原文', async (format, path) => {
  const cases = [
    { value: 'fast', expected: 'priority', mode: 'policy' },
    { value: 'unknown', expected: undefined, mode: 'policy' },
    { value: ' priority ', expected: 'priority', mode: 'policy' },
    { value: 'flex', expected: 'flex', mode: 'original' },
    { value: null, expected: null, mode: 'original' },
    { value: undefined, expected: undefined, mode: 'original' },
  ];
  const textFor = (value: unknown) => ' ' + JSON.stringify({
    ...clientRequest(path.endsWith('/compact') ? 'compact' : format, model).body, service_tier: value,
  }) + '\n';
  const texts = cases.map(({ value }) => textFor(value));
  withConfig({ openAiServiceTierRules: [] });
  for (const enabled of [false, true]) {
    sent.length = 0;
    const { key, logs } = await fixture(format, enabled);
    for (const text of texts) await post(key.key, path, text);
    expect(sent.map((item) => item.url)).toEqual(texts.map(() => path));
    for (const [index, { value, expected, mode }] of cases.entries()) {
      const regular = format === 'chat' ? value : expected ?? undefined;
      const { bytes } = sent[index];
      expect(JSON.parse(bytes.toString()).service_tier).toBe(enabled ? expected : regular);
      expect(hash(bytes) === hash(texts[index])).toBe(enabled && mode === 'original');
    }
    if (enabled) {
      expect((await logs()).map((log) => parseProxyLogMetadata(log.errorMessage!).protocol?.dispatches[0].requestBody))
        .toEqual(cases.map(({ mode }) => mode));
    }
  }

  sent.length = 0;
  withConfig({ openAiServiceTierRules: [{ action: 'filter', tiers: ['*'] }] });
  const { key, logs } = await fixture(format);
  await post(key.key, path, textFor('unknown'));
  await post(key.key, path, textFor('flex'));
  expect(sent.map((item) => item.url)).toEqual([path, path]);
  for (const item of sent) expect(JSON.parse(item.bytes.toString())).not.toHaveProperty('service_tier');
  expect((await logs()).map((log) => parseProxyLogMetadata(log.errorMessage!).protocol?.dispatches[0].requestBody))
    .toEqual(['policy', 'policy']);
});

it.each(['chat', 'responses'] as const)('%s 命中服务等级阻止规则时返回 400 且不派发', async (format) => {
  withConfig({ openAiServiceTierRules: [{ action: 'block', tiers: ['priority'] }] });
  const { key } = await fixture(format);
  const response = await harness.send(format, model, key.key, false, { body: { service_tier: 'fast' } });
  expect(await response.text()).toContain("service_tier 'priority'");
  expect(response.status).toBe(400);
  expect(sent).toHaveLength(0);
});

it('命中字段改写或服务等级策略时按配置发送，未命中仍原样', async () => {
  const { normalizePayloadRulesConfig } = await import('../../services/payloadRules.js');
  const { key } = await fixture('responses');
  const rules = (name: string) => normalizePayloadRulesConfig({ override: [{ models: [{ name }], params: { temperature: 0.5 } }] });
  const text = sample('responses');
  withConfig({ payloadRules: rules('other'), openAiServiceTierRules: [{ action: 'filter', tiers: ['priority'] }] });
  await post(key.key, '/v1/responses', text);
  await post(key.key, '/v1/responses', text.replace('{', '{"service_tier":"fast",'));
  withConfig({ payloadRules: rules(model) });
  await post(key.key, '/v1/responses', text);
  expect(hash(sent[0].bytes)).toBe(hash(text));
  expect(JSON.parse(sent[1].bytes.toString())).not.toHaveProperty('service_tier');
  expect(JSON.parse(sent[2].bytes.toString())).toHaveProperty('temperature', 0.5);
});

it('即使默认值已经存在，匹配到用户策略也沿用常规处理', async () => {
  const { normalizePayloadRulesConfig } = await import('../../services/payloadRules.js');
  const { key, logs } = await fixture('chat');
  withConfig({ payloadRules: normalizePayloadRulesConfig({
    default: [{ models: [{ name: model }], params: { temperature: 0.3 } }],
  }) });
  const text = sample('chat').replace('{', '{"temperature":0.75,');
  await post(key.key, '/v1/chat/completions', text);
  expect(JSON.parse(sent[0].bytes.toString())).toMatchObject({ temperature: 0.75, stream: false });
  expect(parseProxyLogMetadata((await logs())[0].errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: 'policy' }]);
});

it('登录类连接与跨协议请求均沿用关闭开关时的字节', async () => {
  const { db, schema } = await import('../../db/index.js');
  for (const login of [true, false]) {
    sent.length = 0;
    for (const enabled of [false, true]) {
      const { key } = await fixture('chat', enabled, model, login ? 'new-api' : 'openai');
      if (login) {
        await db.update(schema.accounts).set({ extraConfig: JSON.stringify({ credentialMode: 'session' }) }).run();
      }
      await post(key.key, '/v1/chat/completions', sample('chat'));
    }
    expect(sent.map(({ url }) => url)).toEqual(Array(2).fill(login ? '/v1/chat/completions' : '/v1/responses'));
    expect(hash(sent[1].bytes)).toBe(hash(sent[0].bytes));
    expect(hash(sent[1].bytes)).not.toBe(hash(sample('chat')));
  }
});

it('文件解析和重复的顶层模型键不复用原文', async () => {
  const { key } = await fixture('chat', true, 'mapped');
  const path = '/v1/chat/completions';
  await post(key.key, path, sample('chat').replace('{', '{"model":"stale",'));
  await post(key.key, path, JSON.stringify(clientRequest('chatFile', model).body));
  expect(JSON.parse(sent[0].bytes.toString())).toMatchObject({ model: 'mapped', stream: false });
  expect(sent[0].bytes.toString()).not.toContain('stale');
  expect(JSON.parse(sent[1].bytes.toString()).messages[0].content[0].type).toBe('image_url');
});

it('并发请求各自保留独立的正文和请求标识', async () => {
  const { key } = await fixture('responses');
  const inputs = Array.from({ length: 8 }, (_, index) => sample('responses').replace('only OK', 'only ' + index));
  await Promise.all(inputs.map((text, index) => post(key.key, '/v1/responses', text, index % 2 ? 'gzip' : 'zstd', {
    'x-client-request-id': String(index),
  })));
  expect(sent).toHaveLength(inputs.length);
  for (const { headers, bytes } of sent) expect(hash(bytes)).toBe(hash(inputs[Number(headers['x-client-request-id'])]));
});

it('站点请求头优先级保留，未提供的客户端身份和 beta 不由代理补造', async () => {
  const { db, schema } = await import('../../db/index.js');
  for (const override of [false, true]) {
    const { key } = await fixture('messages');
    await db.update(schema.sites).set({
      customHeaders: JSON.stringify({ 'user-agent': 'site-client', 'content-encoding': 'gzip', 'content-length': '1' }),
      customHeadersOverrideRequestHeaders: override,
    }).run();
    await post(key.key, '/v1/messages', sample('messages'));
    const { headers } = sent.at(-1)!;
    expect(headers['user-agent']).toBe(override ? 'site-client' : 'test-client');
    expect(headers['content-encoding']).toBeUndefined();
    expect(headers['content-length']).toBe(String(Buffer.byteLength(sample('messages'))));
    for (const name of ['x-app', 'anthropic-beta', 'x-stainless-os', 'x-claude-code-session-id']) {
      expect(headers).not.toHaveProperty(name);
    }
  }
});
