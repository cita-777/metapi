import {
  downstreamFormats, downstreamPath, useProxyConformance, type DownstreamFormat,
} from '../../test-fixtures/proxyConformance.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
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
  // 原生 Gemini 转换要求站点配置为 HTTPS，传输层只把目标地址换成回环服务。
  fetchMock.mockImplementation((target: string, init: RequestInit) => {
    const { pathname, search } = new URL(target);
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
  const compatible = target === 'chat' && source !== 'gemini';
  const platform = compatible ? 'gemini' : { chat: 'new-api', responses: 'openai', messages: 'claude', gemini: 'gemini' }[target];
  upstream.requests.length = bodies.length = 0;
  const url = upstream.url.replace('http:', 'https:');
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

it.each(matrix.filter(({ source, target }) => source !== 'chat' && target !== 'chat'))(
  '$source → $target 工具结果中的图片、文本和错误状态 stream=$stream',
  async ({ source, target, stream }) => {
    const body = await forward(source, target, stream, request(source, true, true));
    const failed = source !== 'responses';
    if (target === 'messages') {
      const block = body.messages.at(-1).content[0];
      expect(block).toMatchObject({ type: 'tool_result', tool_use_id: id, content: [text(result), image.messages] });
      expect(block.is_error === true).toBe(failed);
    } else if (target === 'responses') {
      expect(body.input).toContainEqual(expect.objectContaining({
        type: 'function_call_output', call_id: id,
        output: [...(failed ? [inputText(expect.stringContaining('is_error=true'))] : []), inputText(result), image.responses],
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

it.each([
  { source: 'chat', body: { response_format: { type: 'json_schema', json_schema: { name } } } },
  { source: 'chat', body: { response_format: { type: 'json_schema', json_schema: { name, schema: { type: 'bogus' } } } } },
  { source: 'responses', body: { text: { format: { type: 'json_schema', name, schema: [] } } } },
  { source: 'responses', body: { text: { format: { type: 'text', schema } } } },
  { source: 'responses', body: { ...format.responses, response_format: { type: 'json_object' } } },
  { source: 'messages', body: { output_config: { format: { type: 'invalid', schema } } } },
  { source: 'gemini', body: { generationConfig: { responseMimeType: 'application/json', responseJsonSchema: 'bad' } } },
  { source: 'gemini', body: { generation_config: { response_mime_type: 'text/x.enum', response_schema: { type: 'STRING' } } } },
] as const)('$source 无效或无法等价转换的输出约束在派发前返回 400 %#', async ({ source, body }) => {
  upstream.requests.length = 0;
  const { model, key } = await harness.fixture('claude', [{ url: upstream.url, sourceModel }]);
  const response = await harness.send(source, model, key.key, false, { body });
  expect(response.status, await response.text()).toBe(400);
  expect(upstream.requests).toHaveLength(0);
});
