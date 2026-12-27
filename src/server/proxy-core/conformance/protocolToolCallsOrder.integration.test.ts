import { downstreamPath, sseData, useProxyConformance, type DownstreamFormat } from '../../test-fixtures/proxyConformance.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { beforeAll, describe, expect, it } from 'vitest';

const harness = useProxyConformance();
const user = { role: 'user', content: 'ping' };
const call = { id: 'call_1', name: 'read', args: { word: '中文' } };
const tool = { type: 'tool_use', id: call.id, name: call.name, input: call.args };
const before = { type: 'text', text: 'BEFORE17' };
const after = { type: 'text', text: 'AFTER17' };
const start = { type: 'message_start', message: { id: 'msg_1', role: 'assistant', content: [] } };
const end = [{ type: 'message_delta', delta: { stop_reason: 'tool_use' } }, { type: 'message_stop' }];
const stopBlock = (index: number) => ({ type: 'content_block_stop', index });
const argument = (index: number, partial_json: string) => ({
  type: 'content_block_delta', index, delta: { type: 'input_json_delta', partial_json },
});
const gemini = (parts: unknown[], finishReason?: string) => ({
  candidates: [{ index: 0, content: { role: 'model', parts }, finishReason }],
});

beforeAll(() => {
  // 仅在传输层将原生 Gemini 要求的 HTTPS 接回本地夹具。
  fetchMock.mockImplementation((url: string, init: RequestInit) =>
    fetch(url.replace('https://127.0.0.1:', 'http://127.0.0.1:'), init));
});

// 携带已配对的调用历史，确保走 Gemini 原生端点。
function history(format: DownstreamFormat) {
  const previous = { name: 'read', arguments: '{}' };
  if (format === 'responses') return { input: [user, { type: 'function_call', call_id: 'old', ...previous },
    { type: 'function_call_output', call_id: 'old', output: 'ok' }, user] };
  if (format === 'messages') return { messages: [user, { role: 'assistant', content: [{ ...tool, id: 'old' }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'old', content: 'ok' }] }, user] };
  return { messages: [user, { role: 'assistant', content: null, tool_calls: [{ type: 'function', id: 'old', function: previous }] },
    { role: 'tool', tool_call_id: 'old', content: 'ok' }, user] };
}

async function replay(downstream: DownstreamFormat, source: 'gemini' | 'messages' | 'responses',
  upstream: unknown[] | Record<string, unknown>, body = source === 'gemini' ? history(downstream) : {}) {
  const stream = Array.isArray(upstream);
  const platform = { messages: 'claude', gemini: 'gemini', responses: 'openai' }[source];
  const result = await harness.replay({ downstream, platform, upstream, stream, body });
  expect(result.paths).toEqual([downstreamPath(source, 'matrix-answer', stream).split('?')[0]]);
  return result;
}

function messageBlocks(events: ReturnType<typeof sseData>) {
  expect(events.slice(-2)).toMatchObject([{ type: 'message_delta', delta: { stop_reason: 'tool_use' } }, { type: 'message_stop' }]);
  const starts = events.filter((event) => event.type === 'content_block_start');
  expect(events.filter((event) => event.type === 'content_block_stop').map((event) => event.index))
    .toEqual(starts.map((_, index) => index));
  return starts.map(({ index, content_block: block }) => {
    const parts = events.filter((event) => event.index === index && event.type === 'content_block_delta');
    if (block.type === 'text') return { ...block, text: block.text + parts.map((event) => event.delta.text).join('') };
    return { ...block, input: JSON.parse(parts.map((event) => event.delta.partial_json).join('')) };
  });
}

function responseOutput(events: ReturnType<typeof sseData>) {
  const output = events.find((event) => event.type === 'response.completed').response.output;
  expect(events.filter((e) => e.type === 'response.output_item.done').map((e) => e.item)).toEqual(output);
  const added = events.filter((e) => e.type === 'response.output_item.added');
  expect(added).toHaveLength(output.length);
  for (const [index, item] of output.entries()) {
    expect(added[index]).toMatchObject({ output_index: index, item: { type: item.type, id: item.id } });
    if (item.type !== 'function_call') continue;
    expect(added[index].item).toMatchObject({ name: item.name, call_id: item.call_id, arguments: '' });
    const parts = events.filter((e) => e.type?.startsWith('response.function_call_arguments.') && e.output_index === index);
    expect(parts.at(-1)).toMatchObject({ type: 'response.function_call_arguments.done', item_id: item.id, arguments: item.arguments });
    expect(parts.slice(0, -1).map((e) => e.delta).join('')).toBe(item.arguments);
  }
  return output;
}

it.each([{}, call.args])('Responses 保留 Gemini 调用的原始 ID，流式参数与整包一致 %j', async (args) => {
  const functionCall = { ...call, id: 'opaque-id', args };
  const frame = gemini([{ functionCall }], 'STOP');
  const expected = [{ type: 'function_call', call_id: functionCall.id, name: call.name, arguments: JSON.stringify(args) }];
  const stream = await replay('responses', 'gemini', [frame]);
  expect(responseOutput(sseData(stream.raw))).toMatchObject(expected);
  expect(JSON.parse((await replay('responses', 'gemini', frame)).raw).output).toMatchObject(expected);
});

it('Gemini 同一显式调用 ID 的参数前缀增长时只追加差额', async () => {
  const args = JSON.stringify(call.args);
  const { raw } = await replay('responses', 'gemini', [
    gemini([{ functionCall: { ...call, args: args.slice(0, 3) } }]),
    gemini([{ functionCall: call }], 'FUNCTION_CALL'),
  ]);
  expect(responseOutput(sseData(raw))).toMatchObject([{ call_id: call.id, name: call.name, arguments: args }]);
});

it.each(['stream', 'json'])('Gemini 缺失的调用 ID 避开显式 ID 和已分配的 ID (%s)', async (mode) => {
  const id = mode === 'stream' ? 'call_gemini_1' : 'call_1';
  const parts = [id, undefined, undefined].map((value, index) => ({
    functionCall: { id: value, name: call.name, args: { index } },
  }));
  const { raw } = await replay('responses', 'gemini', mode === 'stream'
    ? [...parts.map((part) => gemini([part])), gemini([], 'STOP')] : gemini(parts, 'STOP'));
  const output = mode === 'stream' ? responseOutput(sseData(raw)) : JSON.parse(raw).output;
  expect(output).toMatchObject(parts.map(({ functionCall }) => ({
    call_id: functionCall.id ?? expect.any(String), name: call.name, arguments: JSON.stringify(functionCall.args),
  })));
  expect(new Set(output.map((item: { call_id: string }) => item.call_id)).size).toBe(parts.length);
});

describe.each(['chat', 'messages', 'responses'] as const)('%s 接收 Gemini 并行工具', (downstream) => {
  it.each([true, false])('跨帧同名调用各有独立参数和 ID (显式 ID=%s)', async (explicit) => {
    const calls = [call, { ...call, id: 'call_2', args: {} }].map((c) => ({ ...c, id: explicit ? c.id : undefined }));
    const { raw, log } = await replay(downstream, 'gemini', [
      ...calls.map((functionCall) => gemini([{ functionCall }])), gemini([], 'STOP'),
    ]);
    expect(log.status).toBe('success');
    const events = sseData(raw);
    const ids = explicit ? ['call_1', 'call_2'] : [expect.any(String), expect.any(String)];
    const args = calls.map((c) => JSON.stringify(c.args));
    if (downstream === 'chat') {
      const choices = events.flatMap((e) => e.choices ?? []);
      expect(choices.at(-1).finish_reason).toBe('tool_calls');
      const tools = choices.flatMap((c) => c.delta.tool_calls ?? []);
      expect(tools).toMatchObject(ids.map((id, index) => ({ index, id, function: { name: call.name, arguments: args[index] } })));
      expect(tools[0].id).not.toBe(tools[1].id);
    } else if (downstream === 'messages') {
      const blocks = messageBlocks(events);
      expect(blocks).toEqual(ids.map((id, index) => ({ ...tool, id, input: calls[index].args })));
      expect(blocks[0].id).not.toBe(blocks[1].id);
    } else {
      const output = responseOutput(events);
      expect(output).toMatchObject(ids.map((call_id, index) => ({ type: 'function_call', call_id, name: call.name, arguments: args[index] })));
      expect(output[0].call_id).not.toBe(output[1].call_id);
    }
  });
});

const ordered = [
  { source: 'messages', downstream: 'responses' }, { source: 'messages', downstream: 'gemini' },
  { source: 'gemini', downstream: 'responses' }, { source: 'gemini', downstream: 'messages' },
  { source: 'messages', downstream: 'chat' }, { source: 'gemini', downstream: 'chat' },
] as const;
describe.each(ordered)('$source 转 $downstream 保留工具两侧正文', ({ source, downstream }) => {
  it.each(['json', 'stream', ...(source === 'gemini' ? ['same frame'] : [])])('%s', async (mode) => {
    const parts = [{ text: before.text }, { functionCall: call }, { text: after.text }];
    const content = [before, tool, after];
    const frames = content.flatMap((block, index) => [
      { type: 'content_block_start', index, content_block: block === tool ? { ...tool, input: {} } : { type: 'text', text: '' } },
      'text' in block ? { type: 'content_block_delta', index, delta: { type: 'text_delta', text: block.text } }
        : argument(index, JSON.stringify(block.input)),
      stopBlock(index),
    ]);
    const upstream = source === 'messages'
      ? mode === 'json' ? { type: 'message', role: 'assistant', content, stop_reason: 'tool_use' } : [start, ...frames, ...end]
      : mode === 'json' ? gemini(parts, 'STOP') : mode === 'same frame' ? [gemini(parts, 'STOP')]
        : [...parts.map((part) => gemini([part])), gemini([], 'STOP')];
    const { raw, log } = await replay(downstream, source, upstream);
    expect(log.status).toBe('success');
    const events = mode === 'json' ? undefined : sseData(raw);
    if (downstream === 'gemini') {
      expect((events ?? [JSON.parse(raw)]).flatMap((e) => e.candidates[0].content.parts)).toEqual(parts);
    } else if (downstream === 'messages') {
      expect(events ? messageBlocks(events) : JSON.parse(raw).content).toEqual(content);
    } else if (downstream === 'chat') {
      const deltas = events ? events.flatMap((e) => e.choices?.map((choice: { delta: object }) => choice.delta) ?? [])
        : [JSON.parse(raw).choices[0].message];
      expect(deltas.map((delta) => delta.content).join('')).toBe(before.text + after.text);
      const calls = deltas.flatMap((delta) => delta.tool_calls ?? []);
      expect(calls[0]).toMatchObject({ id: call.id, function: { name: call.name } });
      if (events) expect(calls.every((c) => c.index === 0)).toBe(true);
      expect(calls.map((c) => c.function.arguments).join('')).toBe(JSON.stringify(call.args));
    } else {
      const output = events ? responseOutput(events) : JSON.parse(raw).output;
      expect(output).toMatchObject([
        { type: 'message', content: [{ text: before.text }] },
        { type: 'function_call', name: call.name, call_id: call.id, arguments: JSON.stringify(call.args) },
        { type: 'message', content: [{ text: after.text }] },
      ]);
      expect(output[0].id).not.toBe(output[2].id);
      if (events) expect(events.filter((e) => e.type?.endsWith('.delta')).map((e) => [e.output_index, e.delta]))
        .toEqual([[0, before.text], [1, JSON.stringify(call.args)], [2, after.text]]);
    }
  });
});

describe.each(['chat', 'responses'] as const)('%s 按 Messages 工具块结束事件交付参数', (downstream) => {
  const open = (input: object) => ({ type: 'content_block_start', index: 0, content_block: { ...tool, input } });
  it.each([
    { input: {}, delta: false }, { input: call.args, delta: false }, { input: { old: true }, delta: true },
  ])('初值 $input，有参数增量=$delta', async ({ input, delta }) => {
    const { raw, log } = await replay(downstream, 'messages', [
      start, open(input), ...(delta ? [argument(0, JSON.stringify(call.args))] : []), stopBlock(0), ...end,
    ]);
    expect(log.status).toBe('success');
    const events = sseData(raw);
    const args = downstream === 'chat'
      ? events.flatMap((e) => e.choices?.[0].delta.tool_calls ?? []).map((t) => t.function?.arguments).join('')
      : responseOutput(events)[0].arguments;
    expect(args).toBe(JSON.stringify(delta ? call.args : input));
  });

  it.each([[], [argument(0, '{')], end])('工具块未结束时不补参数或成功帧 %#', async (...tail) => {
    const { raw, log } = await replay(downstream, 'messages', [start, open({}), ...tail]);
    expect(log.status).toBe('failed');
    expect(raw).not.toMatch(/"arguments":"\{\}"|"delta":"\{\}"|response\.completed|response\.function_call_arguments\.done|"finish_reason":"tool_calls"/);
  });
});

it.each(['json', '', '{}', 'terminal'])('Messages 经 Responses 调用 Skill 后用实际参数和 ID 回传结果 (%s)', async (mode) => {
  const input = { skill: 'superpowers:using-superpowers' };
  const item = { type: 'function_call', id: 'fc_skill', call_id: 'call_skill', name: 'Skill', arguments: JSON.stringify(input) };
  const pos = { output_index: 0, item_id: item.id };
  const response = { object: 'response', status: 'completed', output: [item] };
  const schema = { type: 'object', properties: { skill: { type: 'string' } }, required: ['skill'] };
  const tools = [{ name: item.name, input_schema: schema }];
  const frames = [
    { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: mode === 'terminal' ? '{}' : mode } },
    ...(mode === 'terminal' ? [] : [
      { type: 'response.function_call_arguments.delta', ...pos, delta: item.arguments },
      { type: 'response.function_call_arguments.done', ...pos, arguments: item.arguments },
      { type: 'response.output_item.done', output_index: 0, item },
    ]),
    { type: 'response.completed', response },
  ];
  fetchMock.mockClear();
  const { raw, log } = await replay('messages', 'responses', mode === 'json' ? response : frames, { tools });
  const blocks = mode === 'json' ? JSON.parse(raw).content : messageBlocks(sseData(raw));
  expect(log.status).toBe('success');
  expect(blocks).toEqual([{ type: 'tool_use', id: item.call_id, name: item.name, input }]);
  const result = { type: 'tool_result', tool_use_id: blocks[0].id, content: 'loaded' };
  await replay('messages', 'responses', { ...response, output: [
    { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'ok' }] },
  ] }, { tools, messages: [user, { role: 'assistant', content: blocks }, { role: 'user', content: [result] }] });
  const posts = fetchMock.mock.calls.filter(([, init]) => init.method === 'POST').map(([, init]) => JSON.parse(init.body));
  expect(posts).toHaveLength(2);
  expect(posts[0].tools).toMatchObject([{ name: item.name, parameters: schema }]);
  expect(posts[1].input.slice(-2)).toMatchObject([
    { type: item.type, name: item.name, call_id: item.call_id, arguments: item.arguments },
    { type: 'function_call_output', call_id: item.call_id, output: result.content },
  ]);
});
