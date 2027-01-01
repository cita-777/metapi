import { fetchMock } from '../../test-fixtures/undiciMock.js';
import {
  downstreamFormats, downstreamPath, useProxyConformance, type DownstreamFormat,
} from '../../test-fixtures/proxyConformance.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';

const harness = useProxyConformance();
const sourceModel = 'matrix-answer';
let upstream: Awaited<ReturnType<typeof startMockUpstream>>;
const bodies: string[] = [];
beforeAll(async () => {
  upstream = await startMockUpstream({
    models: [sourceModel],
    onJsonBody(text: string) { bodies.push(text); },
  });
  // 原生 Gemini 转换要求站点配置为 HTTPS，生成请求都发到回环服务。
  fetchMock.mockImplementation((target: string, init: RequestInit) => {
    const { pathname, search } = new URL(target);
    // 有工具历史时 Gemini 站点会改发原生请求，用只声明 Chat 的目录验证 Messages → Chat。
    if (target === upstream.url + '/api/pricing') {
      return Promise.resolve(Response.json({ data: [
        { model_name: sourceModel, model_ratio: 1, supported_endpoint_types: ['chat'] },
      ] }));
    }
    return fetch(upstream.url + pathname + search, init);
  });
});
afterAll(() => upstream?.close());

const schema = {
  type: 'object', properties: { word: { type: 'string' } }, required: ['word'], additionalProperties: false,
};
const definition = { name: 'answer', schema, description: 'One word', strict: true };
const format = {
  chat: { response_format: { type: 'json_schema', json_schema: definition } },
  responses: { text: { format: { type: 'json_schema', ...definition } } },
  messages: { output_config: { format: { type: 'json_schema', schema } } },
  gemini: { generationConfig: { responseMimeType: 'application/json', responseJsonSchema: schema } },
};
const data = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
const url = 'data:image/png;base64,' + data;
const image = {
  chat: { type: 'image_url', image_url: { url } },
  responses: { type: 'input_image', image_url: url },
  messages: { type: 'image', source: { type: 'base64', media_type: 'image/png', data } },
  gemini: { inlineData: { mimeType: 'image/png', data } },
};
const id = 'call_lookup';
const name = 'lookup';
const instruction = '\n  Keep indentation.\t\n';
const before = '\n  first \t';
const after = ' second\n';
const adjacent = ['\n  one ', ' two\t\n'];
const result = '\n  missing file\t\n';
const marker = '[tool_result is_error=true]\n';
const text = (text: string) => ({ type: 'text', text });
const inputText = (text: string) => ({ type: 'input_text', text });

function request(source: DownstreamFormat, history: boolean, multimodal = false) {
  const prior = { role: 'user', content: 'lookup' };
  const turns = [
    { role: 'user', content: 'start' },
    { role: 'assistant', content: adjacent.map((text) => ({ type: source === 'responses' ? 'output_text' : 'text', text })) },
  ];
  switch (source) {
    case 'chat': return {
      messages: [
        { role: 'system', content: instruction }, ...turns,
        ...(history ? [
          prior, { role: 'assistant', content: null, tool_calls: [{ id, type: 'function', function: { name, arguments: '{}' } }] },
          { role: 'tool', tool_call_id: id, content: result },
        ] : []),
        { role: 'user', content: [text(before), { type: 'image_url', image_url: { url, detail: 'high' } }, text(after)] },
      ],
    };
    case 'responses': return {
      instructions: instruction,
      input: [
        ...turns,
        ...(history ? [
          prior, { type: 'function_call', call_id: id, name, arguments: '{}' },
          { type: 'function_call_output', call_id: id, output: multimodal ? [inputText(result), image.responses] : result },
        ] : []),
        { role: 'user', content: [inputText(before), { ...image.responses, detail: 'high' }, inputText(after)] },
      ],
    };
    case 'messages': return {
      system: instruction,
      messages: [
        ...turns,
        ...(history ? [prior, { role: 'assistant', content: [{ type: 'tool_use', id, name, input: {} }] }] : []),
        { role: 'user', content: [
          ...(history ? [{ type: 'tool_result', tool_use_id: id, is_error: true, content: multimodal ? [text(result), image.messages] : result }] : []),
          text(before), image.messages, text(after),
        ] },
      ],
    };
    case 'gemini': return {
      systemInstruction: { parts: [{ text: instruction }] },
      contents: [
        { role: 'user', parts: [{ text: 'start' }] },
        { role: 'model', parts: adjacent.map((text) => ({ text })) },
        ...(history ? [
          { role: 'user', parts: [{ text: 'lookup' }] },
          { role: 'model', parts: [{ functionCall: { id, name, args: {} } }] },
          { role: 'user', parts: [{ functionResponse: {
            id, name, response: { error: result }, ...(multimodal ? { parts: [image.gemini] } : {}),
          } }] },
        ] : []),
        { role: 'user', parts: [{ text: before }, image.gemini, { text: after }] },
      ],
    };
  }
}

async function forward(source: DownstreamFormat, target: DownstreamFormat, stream: boolean, body: Record<string, unknown>) {
  // Gemini 站点没有工具历史时走兼容端点。原生请求必须命中实际的 generateContent 路径。
  const compatible = target === 'chat' && (source === 'chat' || source === 'responses');
  const platform = compatible ? 'gemini' : { chat: 'new-api', responses: 'openai', messages: 'claude', gemini: 'gemini' }[target];
  upstream.requests.length = bodies.length = 0;
  const url = platform === 'new-api' ? upstream.url : upstream.url.replace('http:', 'https:');
  const { model, key } = await harness.fixture(platform, [{ url, sourceModel }]);
  const response = await harness.send(source, model, key.key, stream, { body });
  expect(response.status, await response.text()).toBe(200);
  const path = compatible ? '/v1beta/openai/chat/completions' : downstreamPath(target, sourceModel, stream).split('?')[0];
  expect(upstream.requests).toMatchObject([{ path, stream, status: 200 }]);
  return JSON.parse(bodies[0]);
}

const matrix = downstreamFormats.flatMap((source) => downstreamFormats.flatMap((target) =>
  [false, true].map((stream) => ({ source, target, stream }))));

it.each(matrix)('$source → $target 保留输出约束、指示及图文顺序 stream=$stream', async ({ source, target, stream }) => {
  const body = await forward(source, target, stream, { ...request(source, target === 'gemini'), ...format[source] });
  const assistant = target === 'gemini' ? body.contents[1] : target === 'responses' ? body.input[1]
    : body.messages[target === 'chat' ? 2 : 1];
  expect(assistant.role).toBe(target === 'gemini' ? 'model' : 'assistant');
  const content = assistant.content ?? assistant.parts;
  const texts = Array.isArray(content) ? content.map((block) => block.text) : [content];
  if (source === target) expect(texts).toEqual(adjacent);
  else expect(texts.join('')).toBe(adjacent.join(''));
  const named = source === 'chat' || source === 'responses';
  const expected = named ? definition : { name: expect.stringMatching(/\S/), schema };
  switch (target) {
    case 'chat':
      expect.soft(body.response_format).toEqual({ type: 'json_schema', json_schema: expected });
      expect.soft(body.messages[0]).toMatchObject({ role: 'system', content: instruction });
      expect(body.messages.at(-1)).toMatchObject({ role: 'user', content: [
        text(before), { type: 'image_url', image_url: { url, ...(named ? { detail: 'high' } : {}) } }, text(after),
      ] });
      break;
    case 'responses':
      expect.soft(body.text?.format).toEqual({ type: 'json_schema', ...expected });
      expect.soft(body.instructions).toBe(instruction);
      expect(body.input.at(-1)).toMatchObject({ role: 'user', content: [
        inputText(before), { ...image.responses, ...(named ? { detail: 'high' } : {}) }, inputText(after),
      ] });
      break;
    case 'messages':
      expect.soft(body).toMatchObject(format.messages);
      expect.soft(Array.isArray(body.system) ? body.system[0].text : body.system).toBe(instruction);
      expect(body.messages.at(-1)).toMatchObject({ role: 'user', content: [text(before), image.messages, text(after)] });
      break;
    case 'gemini':
      expect.soft(body).toMatchObject(format.gemini);
      expect.soft(body.systemInstruction.parts).toEqual([{ text: instruction }]);
      expect(body.contents.at(-1)).toMatchObject({ role: 'user', parts: [{ text: before }, image.gemini, { text: after }] });
      break;
  }
});

it.each(downstreamFormats)('Gemini → %s 只在跨协议时转换嵌套类型、边界和可空约束', async (target) => {
  const generationConfig = {
    responseMimeType: 'application/json',
    responseSchema: { type: 'OBJECT', properties: {
      Tags: { type: 'ARRAY', minItems: '1', items: { type: 'STRING', nullable: true, enum: ['A'] } },
    } },
  };
  const schema = { type: 'object', properties: {
    Tags: { type: 'array', minItems: 1, items: { type: ['string', 'null'], enum: ['A', null] } },
  } };
  const body = await forward('gemini', target, false, { generationConfig });
  if (target === 'gemini') expect(body.generationConfig).toEqual(generationConfig);
  if (target === 'chat') expect(body.response_format).toEqual({ type: 'json_schema', json_schema: { name: 'response', schema } });
  if (target === 'responses') expect(body.text.format).toEqual({ type: 'json_schema', name: 'response', schema });
  if (target === 'messages') expect(body.output_config.format).toEqual({ type: 'json_schema', schema });
});

it('Responses 同时声明等价的 text.format 和 response_format 时只发送原生格式', async () => {
  const body = await forward('responses', 'responses', false, { ...format.responses, ...format.chat });
  expect(body.text).toEqual(format.responses.text);
  expect(body).not.toHaveProperty('response_format');
});

it.each(matrix.filter(({ source, target }) => source !== 'chat' && !(source === 'responses' && target === 'chat')))(
  '$source → $target 工具结果中的图片、文本和错误状态 stream=$stream',
  async ({ source, target, stream }) => {
    const body = await forward(source, target, stream, request(source, true, true));
    const failed = source !== 'responses';
    if (target === 'chat') {
      expect(body.messages).toContainEqual({ role: 'tool', tool_call_id: id, content: [text(marker), text(result), image.chat] });
    } else if (target === 'messages') {
      const block = body.messages.at(-1).content[0];
      expect(block).toMatchObject({ type: 'tool_result', tool_use_id: id, content: [text(result), image.messages] });
      expect(block.is_error === true).toBe(failed);
    } else if (target === 'responses') {
      expect(body.input).toContainEqual(expect.objectContaining({
        type: 'function_call_output', call_id: id,
        output: [...(failed ? [inputText(marker)] : []), inputText(result), image.responses],
      }));
    } else {
      expect(body.contents).toContainEqual(expect.objectContaining({
        role: 'user', parts: [{ functionResponse: {
          id, name, response: failed ? { error: result } : { result }, parts: [image.gemini],
        } }],
      }));
    }
  },
);

it('Chat 的工具结果对象带业务 type 和 text 时，跨协议保留完整 JSON', async () => {
  const result = { type: 'directory', entries: ['a'], text: 'one file' };
  const messages = [
    { role: 'assistant', tool_calls: [{ id, type: 'function', function: { name, arguments: '{}' } }] },
    { role: 'tool', tool_call_id: id, content: result },
  ];
  const gemini = await forward('chat', 'gemini', false, { messages });
  expect(gemini.contents.at(-1).parts).toEqual([{ functionResponse: { id, name, response: { result } } }]);
  const responses = await forward('chat', 'responses', false, { messages });
  expect(responses.input.at(-1)).toEqual({ type: 'function_call_output', call_id: id, output: JSON.stringify(result) });
  const anthropic = await forward('chat', 'messages', false, { messages });
  expect(anthropic.messages.at(-1).content).toMatchObject([{ type: 'tool_result', tool_use_id: id, content: JSON.stringify(result) }]);
});

it('成功的图文工具结果中与错误标记相同的文本原样发送到 Gemini 和 Messages', async () => {
  const tool = { type: 'tool_result', tool_use_id: id, content: [text(marker), image.messages] };
  const gemini = await forward('messages', 'gemini', false, { messages: [
    { role: 'assistant', content: [{ type: 'tool_use', id, name, input: {} }] },
    { role: 'user', content: [tool] },
  ] });
  expect(gemini.contents.at(-1).parts).toEqual([
    { functionResponse: { id, name, response: { result: marker }, parts: [image.gemini] } },
  ]);
  const messages = await forward('chat', 'messages', false, { messages: [
    { role: 'assistant', tool_calls: [{ id, type: 'function', function: { name, arguments: '{}' } }] },
    { role: 'tool', tool_call_id: id, content: [text(marker), image.chat] },
  ] });
  const blocks = messages.messages.at(-1).content;
  expect(blocks).toMatchObject([tool]);
  expect(blocks[0]).not.toHaveProperty('is_error');
});

const enumOutput = { generation_config: { response_mime_type: 'text/x.enum', response_schema: { type: 'STRING', enum: ['A', 'B'] } } };

it.each([
  enumOutput,
  { generationConfig: { responseMimeType: 'application/json', responseSchema: { type: 'ARRAY', maxItems: '9007199254740993' } } },
])('三个兼容通道在前时，第一次换通道就向原生 Gemini 发送原始约束 %j', async (body) => {
  withConfig({ proxyMaxChannelAttempts: 3 });
  upstream.requests.length = bodies.length = 0;
  const channels = ['claude', 'new-api', 'openai', 'gemini'].map((platform) => ({ url: upstream.url, sourceModel, platform }));
  const { model, key, channelIds, logs } = await harness.fixture('claude', channels);
  const response = await harness.send('gemini', model, key.key, false, { body });
  expect(response.status, await response.text()).toBe(200);
  expect(upstream.requests).toMatchObject([{ path: downstreamPath('gemini', sourceModel, false) }]);
  expect(JSON.parse(bodies[0])).toMatchObject(body);
  expect(await logs()).toMatchObject([{ channelId: channelIds[3], status: 'success', retryCount: 1 }]);
  const { db, schema } = await import('../../db/index.js');
  const saved = await db.select().from(schema.routeChannels).all();
  expect(saved.find((channel) => channel.id === channelIds[0])).toMatchObject({ failCount: 0, cooldownUntil: null });
});

it.each([
  { scenario: '只有兼容通道', native: false },
  { scenario: '固定兼容通道', native: true, forced: true },
  { scenario: '不允许重试', native: true, attempts: 1 },
  { scenario: '非对象 responseSchema', native: true, body: { generationConfig: { responseSchema: 'x' } } },
])('$scenario 时返回本地 400，不派发请求', async ({ native, forced, attempts, body = enumOutput }) => {
  upstream.requests.length = 0;
  if (attempts) withConfig({ proxyMaxChannelAttempts: attempts });
  const { model, key, channelIds } = await harness.fixture('claude', [
    { url: upstream.url, sourceModel },
    ...(native ? [{ url: upstream.url, sourceModel, platform: 'gemini' }] : []),
  ]);
  const headers = forced
    ? { 'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': String(channelIds[0]) } : undefined;
  const response = await harness.send('gemini', model, key.key, false, { body, headers });
  expect(response.status).toBe(400);
  expect(await response.json()).toMatchObject({ error: { type: 'invalid_request_error', message: expect.stringContaining('generationConfig') } });
  expect(upstream.requests).toHaveLength(0);
});

const oversized = { enum: Array(10000).fill(0) };
it.each([
  { source: 'chat', body: { response_format: { type: 'json_schema', json_schema: { name, schema: oversized } } } },
  { source: 'responses', body: { text: { format: { type: 'json_schema', name, schema: oversized } } } },
  { source: 'messages', body: { output_config: { format: { type: 'json_schema', schema: oversized } } } },
  { source: 'gemini', body: { generationConfig: { responseSchema: oversized } } },
  { source: 'chat', body: { response_format: { type: 'json_schema', json_schema: { name } } } },
  { source: 'chat', body: { response_format: { type: 'json_schema', json_schema: { name, schema: { type: 'bogus' } } } } },
  { source: 'responses', body: { text: { format: { type: 'json_schema', name, schema: [] } } } },
  { source: 'responses', body: { text: { format: { type: 'text', schema } } } },
  { source: 'responses', body: { ...format.responses, response_format: { type: 'json_object' } } },
  { source: 'messages', body: { output_config: { format: { type: 'invalid', schema } } } },
  { source: 'gemini', body: { generationConfig: { responseMimeType: 'application/json', responseJsonSchema: 'bad' } } },
  { source: 'gemini', body: { generationConfig: { responseSchema: { type: 'OBJECT', anyOf: [{ type: 'FOO' }] } } } },
  { source: 'gemini', body: { generationConfig: { responseSchema: { type: 'ARRAY', minItems: '1.5' } } } },
  { source: 'chat', body: { response_format: { type: 'json_schema', json_schema: { name, schema: { $defs: { a: { type: 'FOO' } } } } } } },
] as const)('$source 无效或无法等价转换的输出约束在派发前返回 400 %#', async ({ source, body }) => {
  upstream.requests.length = 0;
  const { model, key } = await harness.fixture('claude', [{ url: upstream.url, sourceModel }]);
  const response = await harness.send(source, model, key.key, false, { body });
  expect(response.status, await response.text()).toBe(400);
  expect(upstream.requests).toHaveLength(0);
});
