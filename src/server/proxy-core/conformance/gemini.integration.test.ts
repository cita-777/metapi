import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { normalizePayloadRulesConfig } from '../../services/payloadRules.js';
import { geminiHistory, downstreamFormats, downstreamPath, responseText, sseData, useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import Fastify, { type FastifyReply } from 'fastify';
import { gzipSync, gunzipSync } from 'node:zlib';
import type { RequestInit } from 'undici';
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { parseProxyLogMessageMeta } from '../../services/proxyLogMessage.js';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import agy from '../../../../test/fixtures/clients/antigravity.json' with { type: 'json' };
import cliRequests from '../../../../test/fixtures/clients/gemini-cli.json' with { type: 'json' };

const harness = useProxyConformance();
const upstream = Fastify({ forceCloseConnections: true });
const seen: { path: string; body: unknown }[] = [];
let received: { headers: Record<string, unknown>; bytes: Buffer };
const sourceModel = 'gemini-fixture';
const meteredModel = 'gemini-metered';
const forcedModel = 'gemini-3-pro-fixture';
const claudeModel = 'claude-fixture';
const routes = [
  { platform: 'gemini', cli: false }, { platform: 'gemini', cli: true },
  { platform: 'antigravity', cli: false }, { platform: 'antigravity', cli: true },
];
const request = {
  contents: [{ role: 'user', parts: [{ text: 'hello' }] }],
  systemInstruction: { parts: [{ text: 'brief' }] },
  tools: [{ functionDeclarations: [{ name: 'lookup' }], googleMaps: {} }],
  generationConfig: { thinkingConfig: { thinkingBudget: -1 }, responseJsonSchema: { type: 'string' } },
};
const snakeRequest = {
  contents: request.contents,
  system_instruction: request.systemInstruction,
  safety_settings: [{ category: 'HARM_CATEGORY_HARASSMENT', threshold: 'BLOCK_ONLY_HIGH' }],
  cached_content: 'cachedContents/fixture',
  tools: [
    { google_search: {} }, { function_declarations: [{ name: 'lookup' }] },
    { googleSearch: {} }, { enterpriseWebSearch: {} },
  ],
  tool_config: { function_calling_config: { mode: 'AUTO' } },
  generation_config: {
    thinking_config: { thinking_budget: -1, include_thoughts: false },
    response_json_schema: { type: 'object', properties: { user_id: { type: 'string' } } },
    max_output_tokens: 12,
  },
};
const usageMetadata = {
  promptTokenCount: 3, candidatesTokenCount: 1, totalTokenCount: 4,
  promptTokensDetails: [{ modality: 'TEXT', tokenCount: 3 }],
};
const parts = [{ text: 'first' }, { functionCall: { name: 'lookup', args: {} }, thoughtSignature: 'sig' }, { text: 'last' }];
const result = {
  promptFeedback: { safetyRatings: [] }, createTime: '2026-01-01T00:00:00Z', extension: 'kept',
  candidates: [
    { index: 0, content: { role: 'model', parts }, finishReason: 'STOP', finishMessage: 'done', safetyRatings: [] },
    { index: 1, content: { role: 'model', parts: [{ text: 'other' }] }, avgLogprobs: 0, finishReason: 'MAX_TOKENS' },
  ],
  usageMetadata,
};
const internalResult = { response: result, trace: 'fixture' };
const count = { totalTokens: 13, promptTokensDetails: [{ modality: 'TEXT', tokenCount: 13 }] };
let url: string;
let replyBody: unknown;

beforeAll(async () => {
  upstream.removeContentTypeParser('application/json');
  upstream.addContentTypeParser<Buffer>('application/json', { parseAs: 'buffer' }, (req, bytes, done) => {
    received = { headers: req.headers, bytes };
    done(null, JSON.parse((req.headers['content-encoding'] === 'gzip' ? gunzipSync(bytes) : bytes).toString()));
  });
  upstream.get('/api/pricing', () => ({
    data: [
      ...[sourceModel, forcedModel, claudeModel].map((model_name) => ({ model_name, model_ratio: 1, completion_ratio: 1 })),
      { model_name: meteredModel, model_ratio: 1, completion_ratio: 4, cache_ratio: 0.5 },
    ],
  }));
  upstream.post('/*', (req, reply) => {
    seen.push({ path: req.url.split('?')[0], body: req.body });
    if (typeof replyBody === 'string') reply.type('text/event-stream');
    if (typeof replyBody === 'function') return replyBody(reply);
    return reply.send(replyBody);
  });
  url = await upstream.listen({ host: '127.0.0.1', port: 0 });
  // 只改账户执行器的固定目标。使用与生产 dispatcher 配套的 fetch，Node 内置版本的回调协议可能不同。
  const { fetch, Response } = await vi.importActual<typeof import('undici')>('undici');
  fetchMock.mockImplementation(async (target: string, init: RequestInit) => {
    const { pathname, search } = new URL(target);
    const response = await fetch(url + pathname + search, init);
    if (pathname !== downstreamPath('gemini', meteredModel, true).split('?')[0]) return response;
    // 强制用量尾帧在下一次 read 才可见，防止同一个网络块掩盖提前结束读取的问题。
    const frames = (await response.text()).split('\n\n').filter(Boolean);
    return new Response(new ReadableStream({
      start(controller) {
        for (const frame of frames) controller.enqueue(new TextEncoder().encode(frame + '\n\n'));
        controller.close();
      },
    }), { headers: response.headers });
  });
});
afterAll(() => upstream.close());

async function fixture(platform: string, response: unknown, model = sourceModel) {
  seen.length = 0;
  replyBody = response;
  return harness.fixture(platform, [{ url, sourceModel: model }]);
}

function post(path: string, key: string, body: unknown) {
  return fetch(harness.address + path, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-goog-api-key': key },
    body: JSON.stringify(body),
  });
}

it.each(routes)('$platform 原生生成保留下划线字段和独立工具对象 (cli=$cli)', async ({ platform, cli }) => {
  const internal = platform === 'antigravity';
  const created = await fixture(platform, internal ? internalResult : result);
  const body = { ...snakeRequest, reasoning_effort: 'high', unknown_field: 'drop' };
  const response = await post(cli ? '/v1internal:generateContent' : `/v1beta/models/${created.model}:generateContent`,
    created.key.key, cli ? { model: created.model, request: body } : body);
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(cli ? (internal ? internalResult : { response: result }) : result);
  const { safety_settings: _safety, generation_config: { max_output_tokens: _max, ...generation_config }, ...rest } = snakeRequest;
  expect(seen).toEqual([internal
    ? { path: '/v1internal:generateContent', body: expect.objectContaining({
      model: sourceModel, request: { ...rest, generation_config, sessionId: expect.any(String) },
    }) }
    : { path: `/v1beta/models/${sourceModel}:generateContent`, body: snakeRequest }]);
  await harness.expectBilledOnce(created, {
    channelId: created.channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});

const schema = { type: 'object', properties: {
  parametersJsonSchema: { type: 'string' }, parameters_json_schema: { type: 'string' }, user_id: { type: 'string' },
} };
const data = { parametersJsonSchema: 'camel', parameters_json_schema: 'snake', user_id: 'u' };
const contents = [
  ...request.contents,
  { role: 'model', parts: [{ functionCall: { name: 'lookup', args: data } }] },
  { role: 'user', parts: [{ functionResponse: { name: 'lookup', response: data } }] },
];

const thinkingUsage = {
  promptTokenCount: 19, cachedContentTokenCount: 5, candidatesTokenCount: 6, thoughtsTokenCount: 3, totalTokenCount: 28,
};
const meteredRoutes = [
  ...downstreamFormats.map((format) => ({ format, preserveOriginalContent: false })),
  { format: 'gemini' as const, preserveOriginalContent: true },
];
it.each(meteredRoutes.flatMap((row) => [false, true].map((stream) => ({ ...row, stream }))))(
  'Gemini → $format 思考与缓存只计一次 (stream=$stream, 原样=$preserveOriginalContent)',
  async ({ format, stream, preserveOriginalContent }) => {
    const candidates = [{ content: { role: 'model', parts: [{ text: 'ok' }] }, finishReason: 'STOP' }];
    const frames = [
      { candidates, usageMetadata: { promptTokenCount: 19, candidatesTokenCount: 2, totalTokenCount: 21 } },
      { usageMetadata: { candidatesTokenCount: 6 } },
      { usageMetadata: { thoughtsTokenCount: 3, cachedContentTokenCount: 5 } },
    ];
    seen.length = 0;
    replyBody = stream ? frames.map((event) => `data: ${JSON.stringify(event)}\n\n`).join('')
      : { candidates, usageMetadata: thinkingUsage };
    // 请求构建器要求 HTTPS。fetchMock 仍将所有请求送到回环 HTTP 服务。
    const created = await harness.fixture('gemini', [{
      url: url.replace('http:', 'https:'), sourceModel: meteredModel, preserveOriginalContent,
    }], meteredModel);
    const response = await harness.send(format, created.model, created.key.key, stream, {
      body: { ...(format === 'gemini' ? { contents } : geminiHistory(format)), ...(stream && format === 'chat' && { stream_options: { include_usage: true } }) },
    });
    const raw = await response.text();
    expect(response.status, raw).toBe(200);
    expect(seen).toMatchObject([{ path: downstreamPath('gemini', meteredModel, stream).split('?')[0] }]);
    // 每百万普通输入 2、缓存 1、输出 8，合计 (14×2 + 5×1 + 9×8) / 1,000,000。
    await harness.expectBilledOnce(created, {
      channelId: created.channelIds[0], stream, cost: 0.000105,
      usage: { promptTokens: 19, completionTokens: 9, totalTokens: 28 },
    });
    const [log] = await created.logs();
    expect(JSON.parse(log.billingDetails!)).toMatchObject({
      usage: { billablePromptTokens: 14, cacheReadTokens: 5, promptTokensIncludeCache: true },
      breakdown: { inputPerMillion: 2, cacheReadPerMillion: 1, outputPerMillion: 8 },
    });
    if (preserveOriginalContent) {
      expect(parseProxyLogMetadata(log.errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: 'original' }]);
    }
    const { accumulateUsageRows, createUsageBuckets, fetchProjectionBatch } = await import('../../services/usageAggregationService.js');
    const buckets = createUsageBuckets();
    accumulateUsageRows(buckets, await fetchProjectionBatch(log.id - 1, 1));
    expect([...buckets.modelDayMap.values()]).toMatchObject([{ totalTokens: 28, totalSpend: 0.000105 }]);

    const events = stream ? sseData(raw) : [JSON.parse(raw)];
    if (format === 'gemini') {
      if (stream) expect(events).toEqual(frames);
      else expect(events[0].usageMetadata).toEqual(thinkingUsage);
    } else if (format === 'chat') {
      expect(events.filter((event) => event.usage)).toMatchObject([{ usage: {
        prompt_tokens: 19, completion_tokens: 9, total_tokens: 28,
        prompt_tokens_details: { cached_tokens: 5 }, completion_tokens_details: { reasoning_tokens: 3 },
      } }]);
    } else if (format === 'responses') {
      const final = stream ? events.find((event) => event.type === 'response.completed')?.response : events[0];
      expect(final.usage).toMatchObject({
        input_tokens: 19, output_tokens: 9, total_tokens: 28,
        input_tokens_details: { cached_tokens: 5 }, output_tokens_details: { reasoning_tokens: 3 },
      });
    } else if (!stream) {
      expect(events[0].usage).toMatchObject({ input_tokens: 14, cache_read_input_tokens: 5, output_tokens: 9 });
    }
  },
);

const secondCallId = 'client_second';
const chatUsage = { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 };
const usage = { input_tokens: 3, output_tokens: 1, total_tokens: 4 };
it.each([
  {
    platform: 'new-api', path: '/v1/chat/completions', field: 'messages',
    next: { choices: [{
      message: { role: 'assistant', tool_calls: [
        { type: 'function', id: secondCallId, function: { name: 'lookup', arguments: '{}' } },
      ] },
      finish_reason: 'tool_calls',
    }], usage: chatUsage },
    done: { choices: [{ message: { role: 'assistant', content: 'done' }, finish_reason: 'stop' }], usage: chatUsage },
    history: [
      { role: 'user' },
      { role: 'assistant', tool_calls: [{ id: 'call_0' }] }, { role: 'tool', tool_call_id: 'call_0' },
      { role: 'assistant', tool_calls: [{ id: secondCallId }] }, { role: 'tool', tool_call_id: secondCallId },
      { role: 'user', content: 'summarize' },
    ],
  },
  {
    platform: 'claude', path: '/v1/messages', field: 'messages',
    next: { type: 'message', role: 'assistant', stop_reason: 'tool_use', usage,
      content: [{ type: 'tool_use', id: secondCallId, name: 'lookup', input: {} }] },
    done: { type: 'message', role: 'assistant', stop_reason: 'end_turn', usage, content: [{ type: 'text', text: 'done' }] },
    history: [
      { role: 'user' },
      { role: 'assistant', content: [{ type: 'tool_use', id: 'call_0' }] },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'call_0' }] },
      { role: 'assistant', content: [{ type: 'tool_use', id: secondCallId }] },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: secondCallId }, { type: 'text', text: 'summarize' }] },
    ],
  },
  {
    platform: 'openai', path: '/v1/responses', field: 'input',
    next: { object: 'response', status: 'completed', usage,
      output: [{ type: 'function_call', call_id: secondCallId, name: 'lookup', arguments: '{}' }] },
    done: { object: 'response', status: 'completed', usage,
      output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'done' }] }] },
    history: [
      { role: 'user' },
      { type: 'function_call', call_id: 'call_0' }, { type: 'function_call_output', call_id: 'call_0' },
      { type: 'function_call', call_id: secondCallId }, { type: 'function_call_output', call_id: secondCallId },
      { role: 'user', content: [{ type: 'input_text', text: 'summarize' }] },
    ],
  },
])('Gemini 经 $path 转发两轮同名工具调用，结果与调用逐一对应', async ({ platform, path, field, next, done, history }) => {
  const created = await fixture(platform, next);
  const first = await harness.send('gemini', created.model, created.key.key, false, { body: { contents } });
  expect(first.status).toBe(200);
  const nextCall = JSON.parse(await first.text()).candidates[0].content;
  expect(nextCall).toMatchObject({ role: 'model', parts: [{ functionCall: { id: secondCallId, name: 'lookup' } }] });

  replyBody = done;
  const second = await harness.send('gemini', created.model, created.key.key, false, { body: { contents: [
    ...contents, nextCall,
    { role: 'user', parts: [
      { function_response: { id: secondCallId, name: 'lookup', response: { ok: true } } }, { text: 'summarize' },
    ] },
  ] } });
  expect(second.status).toBe(200);
  expect(responseText('gemini', await second.text())).toBe('done');
  expect(seen).toMatchObject([
    { path, body: { [field]: history.slice(0, 3) } },
    { path, body: { [field]: history } },
  ]);
});

it('Gemini 原生直通保持工具历史的原始写法，不为缺失的 ID 补值', async () => {
  const created = await fixture('gemini', result);
  const body = { contents: [
    ...contents,
    { role: 'model', parts: [{ function_call: { id: 'client_second', name: 'lookup', args: {} } }] },
    { role: 'user', parts: [{ function_response: { id: 'client_second', name: 'lookup', response: {} } }, { text: 'done' }] },
  ] };
  const start = fetchMock.mock.calls.length;
  const response = await harness.send('gemini', created.model, created.key.key, false, { body });
  expect(await response.json()).toEqual(result);
  expect(seen).toEqual([{ path: `/v1beta/models/${sourceModel}:generateContent`, body }]);
  const dispatched = fetchMock.mock.calls.slice(start).find(([target]) => new URL(target).pathname === seen[0].path);
  expect(dispatched?.[1].body).toBe(JSON.stringify(body));
});

const spellings = [
  {
    safety: 'safetySettings', generation: 'generationConfig', max: 'maxOutputTokens',
    declarations: 'functionDeclarations', parameters: 'parametersJsonSchema',
    config: 'toolConfig', calling: 'functionCallingConfig',
  },
  {
    safety: 'safety_settings', generation: 'generation_config', max: 'max_output_tokens',
    declarations: 'function_declarations', parameters: 'parameters_json_schema',
    config: 'tool_config', calling: 'function_calling_config',
  },
];

it.each(spellings.flatMap((keys) => [sourceModel, claudeModel].flatMap((model) =>
  [false, true].map((cli) => ({ ...keys, model, cli })),
)))('账户生成按模型适配 $model 的 $parameters，保留用户键名 (cli=$cli)', async (keys) => {
  const { model, cli } = keys;
  const claude = model === claudeModel;
  const created = await fixture('antigravity', internalResult, model);
  const generation = { [keys.max]: 12, temperature: 0 };
  const calling = { mode: 'ANY', allowedFunctionNames: ['lookup'] };
  const retrievalConfig = { languageCode: 'zh-CN' };
  const body = {
    contents,
    [keys.safety]: snakeRequest.safety_settings,
    [keys.generation]: generation,
    [keys.config]: { [keys.calling]: calling, retrievalConfig },
    tools: [{ [keys.declarations]: [{ name: 'lookup', [keys.parameters]: schema }] }, { google_search: {} }],
  };
  const response = cli
    ? await post('/v1internal:generateContent', created.key.key, { model: created.model, request: body })
    : await harness.send('gemini', created.model, created.key.key, false, { body });
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(cli ? internalResult : result);
  expect(seen).toEqual([{
    path: claude ? '/v1internal:streamGenerateContent' : '/v1internal:generateContent',
    body: expect.objectContaining({
      model, requestId: expect.any(String),
      request: {
        contents, sessionId: expect.any(String),
        [keys.generation]: claude ? generation : { temperature: 0 },
        [keys.config]: { [keys.calling]: claude ? { mode: 'VALIDATED' } : calling, retrievalConfig },
        tools: [{ [keys.declarations]: [{ name: 'lookup', parameters: schema }] }, { google_search: {} }],
      },
    }),
  }]);
  await harness.expectBilledOnce(created, {
    channelId: created.channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});

it('账户生成只发送一份工具配置，声明改名后同名参数取后写的值', async () => {
  const created = await fixture('antigravity', internalResult, claudeModel);
  const other = { type: 'string' };
  const body = {
    contents: request.contents,
    safetySettings: [], safety_settings: [],
    tool_config: { functionCallingConfig: { mode: 'ANY' }, function_calling_config: { mode: 'NONE' } },
    tools: [{ functionDeclarations: [
      { name: 'first', parametersJsonSchema: other, parameters: schema },
      { name: 'second', parameters: other, parametersJsonSchema: schema },
      { name: 'third', parametersJsonSchema: schema, parameters_json_schema: other },
    ] }],
  };
  const response = await harness.send('gemini', created.model, created.key.key, false, { body });
  expect(await response.json()).toEqual(result);
  expect(seen).toEqual([{ path: '/v1internal:streamGenerateContent', body: expect.objectContaining({
    request: {
      contents: request.contents, sessionId: expect.any(String),
      tool_config: { function_calling_config: { mode: 'VALIDATED' } },
      tools: [{ functionDeclarations: ['first', 'second', 'third'].map((name) => ({ name, parameters: schema })) }],
    },
  }) }]);
});

it('跨协议生成在没有工具配置时也为账户 Claude 请求设置调用模式', async () => {
  const created = await fixture('antigravity', internalResult, claudeModel);
  const response = await harness.send('chat', created.model, created.key.key);
  expect(response.status).toBe(200);
  expect(seen).toMatchObject([{ path: '/v1internal:streamGenerateContent', body: {
    model: claudeModel, request: { toolConfig: { functionCallingConfig: { mode: 'VALIDATED' } } },
  } }]);
});

it.each(spellings)('普通 Key 生成和账户计数均不改写 $parameters 或生成限制', async (keys) => {
  const body = {
    contents, [keys.safety]: snakeRequest.safety_settings, [keys.generation]: { [keys.max]: 12 },
    tools: [{ [keys.declarations]: [{ name: 'lookup', [keys.parameters]: schema }] }],
  };
  const ordinary = await fixture('gemini', result);
  const generated = await harness.send('gemini', ordinary.model, ordinary.key.key, false, { body });
  expect(await generated.json()).toEqual(result);
  expect(seen).toEqual([{ path: `/v1beta/models/${sourceModel}:generateContent`, body }]);

  const account = await fixture('antigravity', count, claudeModel);
  const counted = await post(`/v1beta/models/${account.model}:countTokens`, account.key.key, {
    generateContentRequest: { ...body, model: account.model },
  });
  expect(await counted.json()).toEqual(count);
  expect(seen).toEqual([{ path: '/v1internal:countTokens', body: { request: { ...body, model: claudeModel } } }]);
});

it.each(routes)('$platform 计数识别 generate_content_request，覆盖内层模型且保留下划线字段 (cli=$cli)', async ({ platform, cli }) => {
  const { model, key, logs } = await fixture(platform, count);
  const body = { contents: [], generate_content_request: { ...snakeRequest, model: 'models/other' } };
  const response = await post(cli ? '/v1internal:countTokens' : `/v1beta/models/${model}:countTokens`, key.key,
    cli ? { model, request: body } : body);
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(count);
  const mapped = { ...snakeRequest, model: 'models/' + sourceModel };
  expect(seen).toEqual([platform === 'gemini'
    ? { path: `/v1beta/models/${sourceModel}:countTokens`, body: { generate_content_request: mapped } }
    : { path: '/v1internal:countTokens', body: { request: mapped } }]);
  expect(await logs()).toMatchObject([{ modelActual: sourceModel, totalTokens: null, estimatedCost: null }]);
});

it.each(routes)('$platform 计数只使用嵌套请求，按授权路由替换冲突模型 (cli=$cli)', async ({ platform, cli }) => {
  const { model, key, logs } = await fixture(platform, count);
  const body = {
    ...(cli ? { contents: [{ parts: [{ text: 'ignored' }] }] } : {}),
    generateContentRequest: { ...request, model: 'models/different', unknown: 'drop' },
  };
  const response = await post(cli ? '/v1internal:countTokens' : `/v1beta/models/${model}:countTokens`, key.key,
    cli ? { model, project: 'client', request: body } : body);
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(count);
  const mapped = { ...request, model: 'models/' + sourceModel };
  expect(seen).toEqual([platform === 'gemini'
    ? { path: `/v1beta/models/${sourceModel}:countTokens`, body: { generateContentRequest: mapped } }
    : { path: '/v1internal:countTokens', body: { request: mapped } }]);
  const attempts = await logs();
  expect(attempts).toMatchObject([{ modelRequested: model, modelActual: sourceModel, status: 'success', totalTokens: null, estimatedCost: null }]);
  expect(parseProxyLogMessageMeta(attempts[0].errorMessage ?? '').usageSource).toBe('unknown');
});

it.each([true, false])('原生 Gemini 生成按请求模型执行改写，原文开关 %s', async preserveOriginalContent => {
  seen.length = 0;
  replyBody = result;
  const created = await harness.fixture('gemini', [{ url, sourceModel, preserveOriginalContent }]);
  withConfig({ payloadRules: normalizePayloadRulesConfig({
    override: [{ models: [{ name: created.model }], params: { 'generationConfig.temperature': 0.25 } }],
  }) });
  const response = await harness.send('gemini', created.model, created.key.key);
  await response.text();
  expect(response.status).toBe(200);
  expect(seen).toMatchObject([{ body: { generationConfig: { temperature: 0.25 } } }]);
});

async function agyFixture(oauthProjectId = agy.body.project, preserveOriginalContent = true) {
  const { db, schema } = await import('../../db/index.js');
  const { model } = agy.body;
  seen.length = 0;
  const created = await harness.fixture('antigravity', [{ url, sourceModel: model, preserveOriginalContent }], model);
  await db.update(schema.accounts).set({ oauthProvider: 'antigravity', oauthProjectId }).run();
  return created;
}

it.each(['原文', '压缩', '其他项目', '重复项目', '改写', '关闭'] as const)('登录项目匹配时保留 Antigravity CLI 请求（%s）', async mode => {
  const { path, method, body } = agy;
  const { model, project } = body;
  if (mode === '改写') withConfig({ payloadRules: normalizePayloadRulesConfig({
    override: [{ models: [{ name: model }], params: { 'generationConfig.temperature': 0.25 } }],
  }) });
  const oauthProjectId = mode === '其他项目' ? 'selected-project' : project;
  replyBody = 'data: ' + JSON.stringify(internalResult) + '\n\n';
  const created = await agyFixture(oauthProjectId, mode !== '关闭');
  const text = JSON.stringify(body, null, 2);
  const raw = mode === '重复项目' ? text.replace('{', '{"pro\\u006aect":"other",') : text;
  const compressed = mode !== '原文';
  const bytes = compressed ? gzipSync(raw, { level: 1 }) : Buffer.from(raw);
  const response = await fetch(harness.address + path, {
    method, headers: {
      authorization: 'Bearer ' + created.key.key, 'content-type': 'application/json', 'user-agent': 'client',
      cookie: 'private', ...(compressed ? { 'content-encoding': 'gzip' } : {}),
    }, body: bytes,
  });
  await response.text();
  expect(response.status).toBe(200);
  expect(seen).toMatchObject([{ body: { model, project: oauthProjectId } }]);
  expect(received.headers.authorization).toBe('Bearer fake');
  expect(received.headers.cookie).toBeUndefined();
  if (mode === '原文' || mode === '压缩') {
    expect(received.bytes.equals(bytes)).toBe(true);
    expect(received.headers['user-agent']).toBe('client');
    expect(received.headers['content-encoding']).toBe(compressed ? 'gzip' : undefined);
  } else {
    expect(received.headers['content-encoding']).toBeUndefined();
    expect(seen[0].body).not.toHaveProperty('requestId', body.requestId);
    if (mode === '改写') expect(seen[0].body).toHaveProperty('request.generationConfig.temperature', 0.25);
  }
  expect(await created.logs()).toMatchObject([{ status: 'success', totalTokens: 4 }]);
});

it.each([429, 503])('Antigravity %s 明确拒绝生成后，备用地址使用重建的请求', async status => {
  const { body, path, method } = agy;
  const { project, model } = body;
  const created = await agyFixture();
  const bytes = gzipSync(JSON.stringify(body, null, 2), { level: 1 });
  let first: typeof received | undefined;
  replyBody = (reply: FastifyReply) => {
    first = received;
    replyBody = 'data: ' + JSON.stringify(internalResult) + '\n\n';
    return reply.code(status).send({ error: { message: 'No capacity available' } });
  };
  const response = await fetch(harness.address + path, {
    method, headers: {
      authorization: 'Bearer ' + created.key.key, 'content-type': 'application/json', 'content-encoding': 'gzip',
    }, body: bytes,
  });
  await response.text();
  expect(response.status).toBe(200);
  expect(first?.bytes.equals(bytes)).toBe(true);
  expect(received.headers['content-encoding']).toBeUndefined();
  expect(seen).toMatchObject([{ body }, { body: { project, model, request: { contents: body.request.contents } } }]);
  expect(seen[1].body).not.toHaveProperty('requestId', body.requestId);
  expect(await created.logs()).toMatchObject([{ status: 'success', totalTokens: 4 }]);
});

it.each(['json', 'sse'])('Antigravity 容量错误带有用量时不再派发（%s）', async format => {
  const { body, path } = agy;
  const created = await agyFixture();
  replyBody = (reply: FastifyReply) => {
    replyBody = internalResult;
    const error = { error: { message: 'No capacity available' }, response: { usageMetadata } };
    reply.code(503);
    return format === 'json' ? reply.send(error) : reply.type('text/event-stream').send('data: ' + JSON.stringify(error) + '\n\n');
  };
  const response = await post(path, created.key.key, body);
  await response.text();
  expect(seen).toHaveLength(1);
  expect(response.status).toBe(503);
  expect(await created.logs()).toMatchObject([{ status: 'failed', totalTokens: 4 }]);
});

it.each([429, 503])('Antigravity %s 错误正文中断时保留状态且不切换地址或通道', async status => {
  const { db, schema } = await import('../../db/index.js');
  const { body, path } = agy;
  const { model, project } = body;
  const channel = { url, sourceModel: model, preserveOriginalContent: true };
  const created = await harness.fixture('antigravity', [channel, { ...channel, url: url + '/backup' }], model);
  await db.update(schema.accounts).set({ oauthProvider: 'antigravity', oauthProjectId: project }).run();
  const { Response } = await vi.importActual<typeof import('undici')>('undici');
  fetchMock.mockResolvedValueOnce(new Response(new ReadableStream({
    start(controller) { controller.error(new Error('connection closed')); },
  }), { status, headers: { 'content-encoding': 'gzip', 'content-length': '120' } }));
  seen.length = 0;
  replyBody = internalResult;
  const response = await post(path, created.key.key, body);
  expect(await response.text()).toBe('');
  expect(response.status).toBe(status);
  expect(seen).toHaveLength(0);
  expect(await created.logs()).toMatchObject([{ status: 'failed', httpStatus: status, totalTokens: null }]);
});

it('Antigravity 计数按路由模型重建内层请求', async () => {
  const { model, project, request: { contents } } = agy.body;
  const created = await agyFixture();
  replyBody = count;
  const path = '/v1internal:countTokens';
  const response = await post(path, created.key.key, { model, project, request: { model: 'models/other', contents } });
  await response.text();
  expect(response.status).toBe(200);
  expect(seen).toEqual([{ path, body: { request: { model: 'models/' + model, contents } } }]);
});

const cliCount = cliRequests['/v1internal:countTokens'];
it.each(['gemini', 'antigravity'])('Gemini CLI 计数经 %s 按 request.model 选路，只向上游传实际模型', async platform => {
  seen.length = 0;
  replyBody = count;
  const model = cliRequests['/v1internal:generateContent'].body.model;
  const created = await harness.fixture(platform, [{ url, sourceModel }], model);
  const response = await fetch(harness.address + '/v1internal:countTokens', {
    method: cliCount.method, headers: { authorization: 'Bearer ' + created.key.key, 'content-type': 'application/json' },
    body: JSON.stringify(cliCount.body),
  });
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(count);
  const { contents } = cliCount.body.request;
  expect(seen).toEqual([platform === 'gemini'
    ? { path: `/v1beta/models/${sourceModel}:countTokens`, body: { contents } }
    : { path: '/v1internal:countTokens', body: { request: { model: 'models/' + sourceModel, contents } } }]);
  expect(await created.logs()).toMatchObject([{
    modelRequested: model, modelActual: sourceModel, status: 'success', totalTokens: null, estimatedCost: null,
  }]);
});

it('嵌套模型不能授权其他路径，普通 contents 计数仍使用原有结构', async () => {
  const allowed = await fixture('gemini', count);
  const missing = await post('/v1internal:countTokens', allowed.key.key, {
    request: { model: allowed.model, contents: request.contents },
  });
  expect(missing.status).toBe(400);
  expect(seen).toEqual([]);
  const generation = await post('/v1internal:generateContent', allowed.key.key, cliCount.body);
  expect(generation.status).toBe(400);
  const other = await fixture('gemini', count);
  const cliDenied = await post('/v1internal:countTokens', allowed.key.key, {
    request: { ...cliCount.body.request, model: 'models/' + other.model },
  });
  expect(cliDenied.status).toBe(503);
  const path = `/v1beta/models/${other.model}:countTokens`;
  const denied = await post(path, allowed.key.key, { generateContentRequest: { model: allowed.model, ...request } });
  expect(denied.status).toBe(503);
  expect(seen).toEqual([]);
  const body = { contents: request.contents };
  const response = await post(path, other.key.key, body);
  expect(await response.json()).toEqual(count);
  expect(seen).toEqual([{ path: `/v1beta/models/${sourceModel}:countTokens`, body }]);
});

it('计数映射目标已经带 models/ 时，路径和嵌套请求只含一个前缀', async () => {
  const mapped = 'models/' + sourceModel;
  const { model, key } = await fixture('gemini', count, mapped);
  const response = await post(`/v1beta/models/${model}:countTokens`, key.key, {
    generateContentRequest: { model: 'models/' + model, contents: request.contents },
  });
  expect(await response.json()).toEqual(count);
  expect(seen).toEqual([{
    path: `/v1beta/${mapped}:countTokens`,
    body: { generateContentRequest: { model: mapped, contents: request.contents } },
  }]);
});

it.each(routes)('$platform 保留 JSON 和原生参数，只按需转换封装并结算一次 (cli=$cli)', async ({ platform, cli }) => {
  const internal = platform === 'antigravity';
  const created = await fixture(platform, internal ? internalResult : result);
  const { model, key, channelIds } = created;
  const response = await post(cli ? '/v1internal:generateContent' : `/v1beta/models/${model}:generateContent`,
    key.key, cli ? { model, request } : request);
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(cli ? (internal ? internalResult : { response: result }) : result);
  expect(seen).toMatchObject([internal
    ? { path: '/v1internal:generateContent', body: { model: sourceModel, request } }
    : { path: `/v1beta/models/${sourceModel}:generateContent`, body: request }]);
  await harness.expectBilledOnce(created, {
    channelId: channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});

it('只有阻止反馈时原样返回，按上游报告记录一次提示用量', async () => {
  const payload = {
    promptFeedback: { blockReason: 'SAFETY', blockReasonMessage: 'blocked' },
    usageMetadata: { promptTokenCount: 4, totalTokenCount: 4 },
  };
  const created = await fixture('gemini', payload);
  const response = await harness.send('gemini', created.model, created.key.key);
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(payload);
  await harness.expectBilledOnce(created, {
    channelId: created.channelIds[0], stream: false, usage: { promptTokens: 4, completionTokens: 0, totalTokens: 4 },
  });
});

it('账户强制流式时按候选合成 JSON，保留工具前后文字、反馈和用量明细', async () => {
  const { candidates, ...metadata } = result;
  const events = [
    { ...metadata, candidates: [{ index: 0, content: { parts: parts.slice(0, 2) } }, candidates[1]],
      usageMetadata: { promptTokenCount: 3, promptTokensDetails: usageMetadata.promptTokensDetails } },
    { candidates: [{ ...candidates[0], content: { parts: parts.slice(2) } }],
      usageMetadata: { promptTokenCount: null, candidatesTokenCount: 1, totalTokenCount: 4 } },
  ];
  const stream = events.map((response) => `data: ${JSON.stringify({ response })}\n\n`).join('');
  const created = await fixture('antigravity', stream, forcedModel);
  const response = await harness.send('gemini', created.model, created.key.key, false, { body: request });
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual(result);
  expect(seen).toMatchObject([{ path: '/v1internal:streamGenerateContent', body: { model: forcedModel, request } }]);
  await harness.expectBilledOnce(created, {
    channelId: created.channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});

it.each([true, false])('账户强制流式合成 JSON 保留两个完全相同的解码位置，缺少结束帧时拒绝聚合 (已结束=%s)', async (finished) => {
  const token = { token: 'a', logProbability: -0.5 };
  const top = { candidates: [token] };
  const stream = ['LOW', 'HIGH'].map((probability) => {
    const response = { candidates: [{
      index: 0, content: { parts: [{ text: 'a' }] },
      logprobsResult: { chosenCandidates: [token], topCandidates: [top] },
      safetyRatings: [{ category: 'HARM_CATEGORY_HARASSMENT', probability }],
    }] };
    return `data: ${JSON.stringify({ response })}\n\n`;
  }).join('');
  const terminal = finished ? 'data: {"response":{"candidates":[{"index":0,"finishReason":"STOP"}]}}\n\n' : '';
  const created = await fixture('antigravity', stream + terminal, forcedModel);
  const response = await harness.send('gemini', created.model, created.key.key);
  if (!finished) {
    expect(response.status).toBe(502);
    expect(await response.json()).toHaveProperty('error.message');
    return;
  }
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual({ candidates: [{
    index: 0, finishReason: 'STOP', content: { role: 'model', parts: [{ text: 'aa' }] },
    logprobsResult: { chosenCandidates: [token, token], topCandidates: [top, top] },
    safetyRatings: [{ category: 'HARM_CATEGORY_HARASSMENT', probability: 'HIGH' }],
  }] });
});

it.each([false, true])('账户强制流式端点返回整段 JSON 时不拼接相邻片段 (cli=%s)', async (cli) => {
  const payload = {
    candidates: [{ content: { parts: [{ text: 'a' }, { text: 'b' }] } }], usageMetadata,
  };
  const wrapped = { response: payload, trace: 'kept' };
  const created = await fixture('antigravity', wrapped, forcedModel);
  const response = cli
    ? await post('/v1internal:generateContent', created.key.key, { model: created.model, request })
    : await harness.send('gemini', created.model, created.key.key);
  expect(response.status).toBe(200);
  expect(seen).toMatchObject([{ path: '/v1internal:streamGenerateContent', body: { model: forcedModel } }]);
  expect(await response.json()).toEqual(cli ? wrapped : payload);
  await harness.expectBilledOnce(created, {
    channelId: created.channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});

it.each(['chat', 'responses', 'messages'] as const)('账户强制流式端点返回整段 JSON 时，%s 仍能读取候选正文', async (format) => {
  const payload = { candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }], usageMetadata };
  const created = await fixture('antigravity', { response: payload }, forcedModel);
  const response = await harness.send(format, created.model, created.key.key);
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(seen).toMatchObject([{ path: '/v1internal:streamGenerateContent', body: { model: forcedModel } }]);
  expect(responseText(format, raw)).toBe('ok');
  await harness.expectBilledOnce(created, {
    channelId: created.channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});

it.each([false, true])('流式请求收到内部 JSON 时仅拆封，逐帧取用量 (array=%s)', async (array) => {
  const created = await fixture('antigravity', array ? [internalResult] : internalResult);
  const response = await harness.send('gemini', created.model, created.key.key, true, { body: request });
  expect(await response.json()).toEqual(array ? [result] : result);
  await harness.expectBilledOnce(created, {
    channelId: created.channelIds[0], stream: true, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
});
