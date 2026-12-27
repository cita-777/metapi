import { responseText, useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import Fastify from 'fastify';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { parseProxyLogMessageMeta } from '../../services/proxyLogMessage.js';

const harness = useProxyConformance();
const upstream = Fastify({ forceCloseConnections: true });
const seen: { path: string; body: unknown }[] = [];
const sourceModel = 'gemini-fixture';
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
  upstream.get('/api/pricing', () => ({
    data: [sourceModel, forcedModel, claudeModel].map((model_name) => ({ model_name, model_ratio: 1, completion_ratio: 1 })),
  }));
  upstream.post('/*', (req, reply) => {
    seen.push({ path: req.url.split('?')[0], body: req.body });
    if (typeof replyBody === 'string') reply.type('text/event-stream');
    return reply.send(replyBody);
  });
  url = await upstream.listen({ host: '127.0.0.1', port: 0 });
  // 账户执行器使用固定目标。所有出站请求都交给本地 HTTP 服务，保留路径、正文和请求头。
  fetchMock.mockImplementation((target: string, init: RequestInit) => {
    const { pathname, search } = new URL(target);
    return fetch(url + pathname + search, init);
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

it('嵌套模型不能授权其他路径，普通 contents 计数仍使用原有结构', async () => {
  const allowed = await fixture('gemini', count);
  const missing = await post('/v1internal:countTokens', allowed.key.key, {
    request: { model: allowed.model, contents: request.contents },
  });
  expect(missing.status).toBe(400);
  expect(seen).toEqual([]);
  const other = await fixture('gemini', count);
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
