import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { downstreamPath, geminiHistory, sseData, useProxyConformance, type DownstreamFormat } from '../../test-fixtures/proxyConformance.js';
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

async function replay(downstream: DownstreamFormat, source: DownstreamFormat,
  upstream: unknown[] | Record<string, unknown>, body = source === 'gemini' ? geminiHistory(downstream) : {}) {
  const stream = Array.isArray(upstream);
  const platform = { chat: 'gemini', messages: 'claude', gemini: 'gemini', responses: 'openai' }[source];
  const result = await harness.replay({ downstream, platform, upstream, stream, body });
  const path = source === 'chat' ? '/v1beta/openai/chat/completions' : downstreamPath(source, 'matrix-answer', stream).split('?')[0];
  expect(result.paths).toEqual([path]);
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

it('Chat 转 Responses 时迟到的工具 ID 补全同一个调用，代理正常收尾', async () => {
  const { raw, log } = await replay('responses', 'chat', [
    { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, type: 'function', function: { name: 'read', arguments: '{"q":' } }] } }] },
    { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'call_real', function: { arguments: '"x"}' } }] } }] },
    { choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] },
  ]);
  expect(raw).not.toContain('Incomplete upstream tool input');
  expect(log).toMatchObject({ status: 'success', terminationReason: 'completed' });
  const events = sseData(raw);
  const added = events.filter((e) => e.type === 'response.output_item.added');
  expect(added).toHaveLength(1);
  expect(added[0].item.id).toEqual(expect.stringMatching(/\S/));
  const id = added[0].item.id;
  const item = { id, type: 'function_call', name: 'read', call_id: 'call_real', arguments: '{"q":"x"}' };
  expect(events.filter((e) => e.type?.startsWith('response.function_call_arguments.'))).toMatchObject([
    { type: 'response.function_call_arguments.delta', output_index: 0, item_id: id, delta: '{"q":' },
    { type: 'response.function_call_arguments.delta', output_index: 0, item_id: id, call_id: item.call_id, delta: '"x"}' },
    { type: 'response.function_call_arguments.done', output_index: 0, item_id: id, call_id: item.call_id, arguments: item.arguments },
  ]);
  expect(events.slice(-3)).toMatchObject([
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: { output: [item] } },
    '[DONE]',
  ]);
});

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

it('Gemini 后到的显式 ID 与已分配的 ID 重名时，两个工具的增量和下一轮结果仍各自配对', async () => {
  const second = { id: 'call_gemini_0', name: 'second', args: { x: 1 } };
  const { raw } = await replay('responses', 'gemini', [
    gemini([{ functionCall: { name: 'first', args: {} } }]),
    gemini([{ functionCall: { ...second, args: '{"x":' } }]),
    gemini([{ functionCall: second }], 'STOP'),
  ]);
  const output = responseOutput(sseData(raw));
  expect(output).toMatchObject([
    { name: 'first', arguments: '{}', call_id: expect.any(String) },
    { name: 'second', arguments: '{"x":1}', call_id: expect.any(String) },
  ]);
  const [firstId, secondId] = [output[0].call_id, output[1].call_id];
  expect(secondId).not.toBe(firstId);
  fetchMock.mockClear();
  await replay('responses', 'gemini', gemini([{ text: 'ok' }], 'STOP'), { input: [
    user, ...output,
    { type: 'function_call_output', call_id: secondId, output: 'two' },
    { type: 'function_call_output', call_id: firstId, output: 'one' },
  ] });
  const posts = fetchMock.mock.calls.filter(([, init]) => init.method === 'POST');
  expect(posts).toHaveLength(1);
  const parts = JSON.parse(posts[0][1].body).contents.flatMap((content: { parts: unknown[] }) => content.parts);
  expect(parts).toEqual(expect.arrayContaining([
    { functionResponse: { id: firstId, name: 'first', response: { result: 'one' } } },
    { functionResponse: { id: secondId, name: 'second', response: { result: 'two' } } },
  ]));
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
  it.each([
    { mode: '显式 ID', first: call.id, second: 'call_2' },
    { mode: '无 ID', first: undefined, second: undefined },
    { mode: '后到的 ID 与已分配的 ID 重名', first: undefined, second: 'call_gemini_0' },
  ])('跨帧同名调用各有独立参数和 ID ($mode)', async ({ first, second }) => {
    const calls = [{ ...call, id: first }, { ...call, id: second, args: {} }];
    const { raw, log } = await replay(downstream, 'gemini', [
      ...calls.map((functionCall) => gemini([{ functionCall }])), gemini([], 'STOP'),
    ]);
    expect(log.status).toBe('success');
    const events = sseData(raw);
    const ids = first ? [first, second] : [expect.any(String), expect.any(String)];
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

describe.each(['messages', 'gemini'] as const)('Responses 转 %s 保留终帧中工具两侧的正文', (downstream) => {
  it.each(['整包', '重放完成帧', '前面有待补齐的无参工具'])('%s', async (mode) => {
    const message = (text: string) => ({ type: 'message', role: 'assistant', content: [{ type: 'output_text', text }] });
    const read = { type: 'function_call', id: 'fc', call_id: call.id, name: call.name, arguments: JSON.stringify(call.args) };
    const empty = { type: 'function_call', id: 'other', call_id: 'call_0', name: 'list' };
    const pending = mode === '前面有待补齐的无参工具';
    const output = [...(pending ? [empty] : []), message(before.text), read, message(after.text)];
    const response = { object: 'response', status: 'completed', output };
    const completed = { type: 'response.completed', response };
    const first = pending
      ? { type: 'response.output_item.added', output_index: 0, item: { ...empty, arguments: '{}' } }
      : completed;
    const { raw, log } = await replay(downstream, 'responses', mode === '整包' ? response : [first, completed]);
    expect(log).toMatchObject({ status: 'success', terminationReason: 'completed' });
    const events = mode === '整包' ? undefined : sseData(raw);
    if (downstream === 'messages') {
      const initial = { type: 'tool_use', id: empty.call_id, name: empty.name, input: {} };
      expect(events ? messageBlocks(events) : JSON.parse(raw).content)
        .toEqual([...(pending ? [initial] : []), before, tool, after]);
    } else {
      const initial = { functionCall: { id: empty.call_id, name: empty.name, args: {} } };
      expect((events ?? [JSON.parse(raw)]).flatMap((e) => e.candidates[0].content.parts))
        .toEqual([...(pending ? [initial] : []), { text: before.text }, { functionCall: call }, { text: after.text }]);
    }
  });
});

describe('Responses 转 Messages，工具名晚于同一消息的前半段', () => {
  const item = { type: 'function_call', id: 'fc', call_id: call.id, arguments: '' };
  const read = { ...item, name: call.name, arguments: JSON.stringify(call.args) };
  const next = { type: 'message', id: 'next', content: [{ type: 'output_text', text: after.text }] };

  it.each(['output_text', 'refusal'])('%s 从输出项补完后再交付工具', async (kind) => {
    const content = kind === 'refusal' ? [{ type: kind, refusal: before.text }] : [{ type: kind, text: before.text }];
    const message = { type: 'message', id: 'm', content };
    const { raw, log } = await replay('messages', 'responses', [
      { type: 'response.' + kind + '.delta', item_id: 'm', delta: 'BEF' },
      { type: 'response.output_item.added', output_index: 1, item },
      { type: 'response.output_item.done', output_index: 0, item: message },
      { type: 'response.completed', response: { status: 'completed', output: [message, read, next] } },
    ]);
    expect(log.status).toBe('success');
    expect(messageBlocks(sseData(raw))).toEqual([before, tool, after]);
  });

  it.each([
    ['output_text', undefined], ['output_text', 2], ['refusal', undefined],
  ] as const)('紧凑终帧不能把工具后的消息归入前面的 %s，output_index=%s', async (kind, output_index) => {
    const { raw, log } = await replay('messages', 'responses', [
      { type: 'response.' + kind + '.delta', output_index: 0, delta: before.text },
      { type: 'response.output_item.added', output_index: 1, item: { ...item, arguments: read.arguments } },
      { type: 'response.output_text.delta', item_id: next.id, delta: after.text.slice(0, -1) },
      { type: 'response.completed', response: { status: 'completed', output: [{ ...next, output_index }, read] } },
    ]);
    expect(log.status).toBe('success');
    expect(messageBlocks(sseData(raw))).toEqual([before, tool, after]);
  });

  it('终帧才将 ID 和下标配对且没有新增文字时，Messages 先交付等候中的同源正文，再交付新旧工具', async () => {
    const message = { type: 'message', id: 'm', output_index: 0, content: [{ type: 'output_text', text: before.text }] };
    const list = { type: 'function_call', id: 'other', call_id: 'all', name: 'list', arguments: '{}' };
    const { raw, log } = await replay('messages', 'responses', [
      { type: 'response.output_text.delta', item_id: 'm', delta: 'BEF' },
      { type: 'response.output_item.added', output_index: 1, item },
      { type: 'response.output_text.delta', output_index: 0, delta: 'ORE17' },
      { type: 'response.completed', response: { status: 'completed', output: [message, read, list, next] } },
    ]);
    expect(log.status).toBe('success');
    expect(messageBlocks(sseData(raw))).toEqual([before, tool, { type: 'tool_use', id: 'all', name: 'list', input: {} }, after]);
  });

  it('跨内容块的内联思考在终帧补全时，Messages 不把它的后缀和正文移到工具后', async () => {
    const part = { type: 'response.output_text.delta', item_id: 'm', output_index: 0 };
    const message = { type: 'message', id: 'm', content: [
      { type: 'output_text', text: '<thi' }, { type: 'output_text', text: 'nk>plan</think>' + before.text },
    ] };
    const { raw, log } = await replay('messages', 'responses', [
      { ...part, content_index: 0, delta: '<thi' },
      { ...part, content_index: 1, delta: 'nk>pl' },
      { type: 'response.output_item.added', output_index: 1, item },
      { type: 'response.completed', response: { status: 'completed', output: [message, read, next] } },
    ]);
    expect(log.status).toBe('success');
    const events = sseData(raw);
    expect(events.filter((e) => e.type === 'content_block_start').map((e) => e.content_block.id ?? e.content_block.type))
      .toEqual(['thinking', 'text', call.id, 'text']);
    expect(events.filter((e) => e.type === 'content_block_delta').map(({ delta }) => delta.thinking ?? delta.text ?? delta.partial_json))
      .toEqual(['pl', 'an', before.text, read.arguments, after.text]);
    expect(events.at(-1)?.type).toBe('message_stop');
  });
});

it('Responses 转 Messages 在拆分终帧前补齐排队的两个自定义工具的输入', async () => {
  const calls = ['one', 'two'].map((input) => ({ type: 'custom_tool_call', call_id: input, name: 'exec', input }));
  const message = { type: 'message', content: [{ type: 'output_text', text: after.text }] };
  const { raw, log } = await replay('messages', 'responses', [
    ...calls.map((item, output_index) => ({ type: 'response.output_item.added', output_index, item: { ...item, input: '' } })),
    { type: 'response.completed', response: { status: 'completed', output: [...calls, message] } },
  ]);
  expect(log.status).toBe('success');
  expect(messageBlocks(sseData(raw))).toEqual([
    ...calls.map(({ call_id: id, name, input }) => ({ type: 'tool_use', id, name, input: { value: input } })), after,
  ]);
});

it('Responses 转 Messages 在调用名补齐后继续发送参数，不让后面的正文越过工具', async () => {
  const item = { type: 'function_call', id: 'fc', call_id: call.id, arguments: '' };
  const piece = { type: 'response.function_call_arguments.delta', output_index: 0, item_id: item.id };
  const { raw, log } = await replay('messages', 'responses', [
    { type: 'response.output_item.added', output_index: 0, item },
    { type: 'response.output_text.delta', output_index: 1, delta: after.text },
    { ...piece, name: call.name, delta: '{"word":' },
    { ...piece, delta: '"中文"}' },
    { type: 'response.completed', response: { status: 'completed', output: [] } },
  ]);
  expect(log.status).toBe('success');
  expect(messageBlocks(sseData(raw))).toEqual([tool, after]);
});

it.each(['{"b":2}', '{"b":'])('排队工具先收到参数 %s 再补名时，Messages 在后文前交付完整调用', async (prefix) => {
  const a = { type: 'function_call', id: 'A', name: 'first', arguments: '{"a":' };
  const b = { type: 'function_call', id: 'B', arguments: prefix };
  const { raw, log } = await replay('messages', 'responses', [
    { type: 'response.output_item.added', output_index: 0, item: a },
    { type: 'response.output_item.added', output_index: 1, item: b },
    { type: 'response.output_text.delta', output_index: 2, delta: after.text },
    { type: 'response.function_call_arguments.delta', output_index: 0, item_id: 'A', delta: '1}' },
    { type: 'response.output_item.done', output_index: 1, item: { ...b, name: 'second', arguments: '{"b":2}' } },
    { type: 'response.completed', response: { status: 'completed', output: [] } },
  ]);
  expect(log.status).toBe('success');
  expect(messageBlocks(sseData(raw))).toEqual([
    { type: 'tool_use', id: 'A', name: 'first', input: { a: 1 } },
    { type: 'tool_use', id: 'B', name: 'second', input: { b: 2 } },
    after,
  ]);
});

it('Messages 等到第一个工具名后，不能在第二个工具仍残缺时交付后文或思考', async () => {
  const a = { type: 'function_call', id: 'A', arguments: '{"a":1}' };
  const b = { type: 'function_call', id: 'B', name: 'second', arguments: '{"b":' };
  const { raw, log } = await replay('messages', 'responses', [
    { type: 'response.output_item.added', output_index: 0, item: a },
    { type: 'response.output_item.added', output_index: 1, item: b },
    { type: 'response.reasoning_summary_text.delta', output_index: 2, delta: 'later-plan' },
    { type: 'response.output_text.delta', output_index: 3, delta: after.text },
    { type: 'response.output_item.done', output_index: 0, item: { ...a, name: 'first' } },
    { type: 'response.failed', response: { status: 'failed', error: { message: 'interrupted' } } },
  ]);
  const events = sseData(raw);
  expect(log.status).toBe('failed');
  expect(events.filter((e) => e.type === 'content_block_start').map((e) => e.content_block.name))
    .toEqual(['first', 'second']);
  expect(events.filter((e) => e.type === 'content_block_stop').map((e) => e.index)).toEqual([0]);
  expect(events.some((e) => e.type === 'message_stop')).toBe(false);
  expect(raw).not.toContain('later-plan');
  expect(raw).not.toContain(after.text);
});

it('Responses 的扁平正文与消息块不一致时，Gemini 保留扁平正文和工具参数', async () => {
  const { raw, log } = await replay('gemini', 'responses', {
    object: 'response', status: 'completed', output_text: '完整正文',
    output: [
      { type: 'message', content: [{ type: 'output_text', text: '摘要' }] },
      { type: 'function_call', call_id: call.id, name: call.name, arguments: JSON.stringify(call.args) },
    ],
  });
  expect(log.status).toBe('success');
  expect(JSON.parse(raw).candidates[0].content.parts).toEqual([{ text: '完整正文' }, { functionCall: call }]);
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

describe.each(['chat', 'responses', 'gemini'] as const)('%s 按 Messages 工具块结束事件交付参数', (downstream) => {
  const open = (input: object, index = 0, id = call.id) => ({
    type: 'content_block_start', index, content_block: { ...tool, id, input },
  });
  const args = JSON.stringify(call.args);
  it.each([
    { input: {}, deltas: [], close: true },
    { input: call.args, deltas: [], close: true },
    { input: { old: true }, deltas: [args], close: true },
    { input: {}, deltas: [args], close: false },
    { input: {}, deltas: [args.slice(0, 4), args.slice(4)], close: false },
    { input: { old: true }, deltas: ['{}'], close: false },
  ])('初值 $input，增量 $deltas，显式关闭=$close', async ({ input, deltas, close }) => {
    const { raw, log } = await replay(downstream, 'messages', [
      start, open(input), ...deltas.map((part) => argument(0, part)), ...(close ? [stopBlock(0)] : []), ...end,
    ]);
    expect(log).toMatchObject({ status: 'success', terminationReason: 'completed' });
    const events = sseData(raw);
    const parts = deltas.length ? deltas : [JSON.stringify(input)];
    if (downstream === 'gemini') {
      expect(events.flatMap((e) => e.candidates[0].content.parts)).toEqual([
        { functionCall: { ...call, args: JSON.parse(parts.join('')) } },
      ]);
      expect(events.at(-1).candidates[0].finishReason).toBe('STOP');
    } else if (downstream === 'chat') {
      const choices = events.flatMap((e) => e.choices ?? []);
      expect(choices.flatMap((c) => c.delta.tool_calls ?? [])).toMatchObject([
        { index: 0, id: call.id, function: { name: call.name } },
        ...parts.map((part) => ({ index: 0, function: { arguments: part } })),
      ]);
      expect(choices.at(-1).finish_reason).toBe('tool_calls');
      expect(events.at(-1)).toBe('[DONE]');
    } else {
      expect(responseOutput(events)).toMatchObject([
        { type: 'function_call', call_id: call.id, name: call.name, arguments: parts.join('') },
      ]);
      expect(events.filter((e) => e.type === 'response.function_call_arguments.delta').map((e) => e.delta)).toEqual(parts);
      expect(events.at(-1)).toBe('[DONE]');
    }
  });

  it.each([true, false])('前一个块缺少关闭事件时仍按原顺序交付，后一块显式关闭=%s', async (close) => {
    const second = { ...call, id: 'call_2', args: {} };
    const { raw, log } = await replay(downstream, 'messages', [
      start, open({}), argument(0, args),
      { type: 'content_block_start', index: 1, content_block: after }, stopBlock(1),
      open({}, 2, second.id), argument(2, '{}'), ...(close ? [stopBlock(2)] : []), ...end,
    ]);
    expect(log.status).toBe('success');
    const events = sseData(raw);
    if (downstream === 'gemini') {
      expect(events.flatMap((e) => e.candidates[0].content.parts))
        .toEqual([{ functionCall: call }, { text: after.text }, { functionCall: second }]);
    } else if (downstream === 'chat') {
      expect(events.flatMap((e) => e.choices?.[0].delta.tool_calls ?? [])).toMatchObject([
        { index: 0, id: call.id }, { index: 0, function: { arguments: args } },
        { index: 1, id: second.id }, { index: 1, function: { arguments: '{}' } },
      ]);
    } else {
      expect(responseOutput(events)).toMatchObject([
        { call_id: call.id, arguments: args }, { type: 'message', content: [{ text: after.text }] },
        { call_id: second.id, arguments: '{}' },
      ]);
    }
  });

  const success = /response\.completed|"finish_reason":"(?:tool_calls|stop)"|data: \[DONE\]|"finishReason":"STOP"/;
  async function expectIncomplete(input: object, tail: unknown[]) {
    const { raw, log } = await replay(downstream, 'messages', [
      start, { type: 'content_block_start', index: 0, content_block: before }, stopBlock(0), open(input, 1), ...tail,
    ]);
    expect(log).toMatchObject({ status: 'failed', terminationReason: 'upstream_error' });
    expect(raw).toContain(before.text);
    expect(raw).not.toMatch(/oldValue|"arguments":"\{\}"|"delta":"\{\}"|"functionCall"/);
    expect(raw).not.toMatch(success);
    return raw;
  }

  it.each([
    { input: {}, tail: [] }, { input: {}, tail: [argument(1, '{')] }, { input: {}, tail: end },
    { input: { oldValue: true }, tail: end },
    ...['', '  ', '{'].map((part) => ({ input: { oldValue: true }, tail: [argument(1, part), ...end] })),
  ])('工具块未完成时不补初值或参数结束帧 %#', async ({ input, tail }) => {
    expect(await expectIncomplete(input, tail)).not.toContain('response.function_call_arguments.done');
  });

  it.each([
    ...['[]', '1'].map((part) => ({ input: { oldValue: true }, tail: [argument(1, part), ...end] })),
    { input: {}, tail: [argument(1, args), end[0]] },
    { input: {}, tail: [argument(1, args), end[0], '[DONE]'] },
    { input: {}, tail: [argument(1, args), open({}, 2, 'call_2'), ...end] },
  ])('仅有合法 JSON 仍需对象参数和 message_stop %#', async ({ input, tail }) => {
    await expectIncomplete(input, tail);
  });

  it('中断前已关闭的块仍然交付，后续块不能凭完整增量补成功', async () => {
    // Gemini 遇到 HTTP 读取错误会断开下游连接，用缺少 message_stop 的 EOF 验证已交付的块。
    const { raw, log, paths } = await harness.replay({
      downstream, platform: 'claude', stream: true, disconnect: downstream !== 'gemini',
      upstream: [start, open({}), argument(0, args), stopBlock(0), open({}, 1, 'call_2'), argument(1, '{}'), end[0]],
    });
    expect(paths).toEqual(['/v1/messages']);
    expect(log.status).toBe('failed');
    expect(raw).toContain(call.id);
    expect(raw).not.toMatch(success);
    if (downstream === 'gemini') {
      expect(sseData(raw).flatMap((e) => e.candidates[0].content.parts)).toEqual([{ functionCall: call }]);
    }
  });
});

describe.each(['chat', 'messages', 'gemini'] as const)('Responses 声明的函数参数转 %s', (downstream) => {
  const item = { type: 'function_call', id: 'fc', call_id: call.id, name: call.name, arguments: '{}' };
  const added = { type: 'response.output_item.added', output_index: 0, item };
  const delta = (value: string) => ({ type: 'response.function_call_arguments.delta', output_index: 0, item_id: item.id, delta: value });

  it.each([
    { declared: '{}', deltas: [], expected: {} },
    { declared: {}, deltas: [' ', '\n'], expected: {} },
    { declared: '{}', deltas: [' ', JSON.stringify(call.args)], expected: call.args },
    { declared: '', deltas: [], expected: undefined },
  ])('完成时只在没有实质参数时使用空对象 $declared $deltas', async ({ declared, deltas, expected }) => {
    const { raw, log } = await replay(downstream, 'responses', [
      { ...added, item: { ...item, arguments: declared } }, ...deltas.map(delta),
      { type: 'response.completed', response: { status: 'completed', output: [] } },
    ]);
    expect(log.status).toBe('success');
    const events = sseData(raw);
    if (downstream === 'gemini') {
      const candidate = events.at(-1).candidates[0];
      expect(candidate.finishReason).toBe('STOP');
      expect(candidate.content.parts).toEqual([{ functionCall: {
        id: call.id, name: call.name, ...(expected && { args: expected }),
      } }]);
    } else {
      const args = downstream === 'chat'
        ? events.flatMap((e) => e.choices?.[0]?.delta?.tool_calls ?? []).map((t) => t.function.arguments).join('')
        : events.map((e) => e.delta?.partial_json).join('');
      expect(args.trim()).toBe(expected ? JSON.stringify(expected) : '');
    }
  });

  it.each(['failed', 'EOF'])('%s 不把尚未确认的空对象发给下游', async (status) => {
    const { raw, log } = await replay(downstream, 'responses', [
      { type: 'response.output_text.delta', item_id: 'first', output_index: 1, delta: 'before' },
      added, delta(' '),
      ...(status === 'failed' ? [{ type: 'response.failed', response: { status } }] : []),
    ]);
    expect(log.status).toBe('failed');
    expect(raw).not.toMatch(/"(?:arguments|partial_json)":"\{\}"|"functionCall"/);
  });
});

it.each(['done', 'completed', 'unpaired'] as const)('Responses 工具参数先于正文到达时，Messages 按首次出现的位置输出 (%s)', async (pair) => {
  const first = { type: 'function_call', id: 'A', name: 'read', arguments: '{"a":1}' };
  const second = { ...first, id: 'B', call_id: 'cb', arguments: '{"b":2}' };
  const { raw, log } = await replay('messages', 'responses', [
    { type: 'response.output_item.done', output_index: 2, item: first },
    { type: 'response.function_call_arguments.delta', call_id: 'cb', name: pair === 'done' ? undefined : 'read', delta: second.arguments },
    { type: 'response.output_text.delta', output_index: 4, delta: after.text },
    ...(pair === 'done' ? [{ type: 'response.output_item.done', output_index: 3, item: second }] : []),
    { type: 'response.completed', response: { status: 'completed', output: pair === 'completed' ? [second] : [] } },
  ]);
  expect(log.status).toBe('success');
  expect(messageBlocks(sseData(raw))).toEqual([
    { type: 'tool_use', id: 'A', name: 'read', input: { a: 1 } },
    { type: 'tool_use', id: 'cb', name: 'read', input: { b: 2 } },
    after,
  ]);
});

it('Responses 多个工具逆序配对时，Messages 保留中间的思考和后续正文', async () => {
  const first = { type: 'function_call', id: 'A', name: 'read', arguments: '{"a":1}' };
  const { raw, log } = await replay('messages', 'responses', [
    { type: 'response.output_item.done', output_index: 2, item: first },
    { type: 'response.function_call_arguments.delta', call_id: 'cb', delta: '{"b":' },
    { type: 'response.reasoning_summary_text.delta', output_index: 4, delta: 'plan' },
    { type: 'response.function_call_arguments.delta', call_id: 'cc', delta: '{"c":' },
    { type: 'response.output_text.delta', output_index: 6, delta: after.text },
    { type: 'response.output_item.done', output_index: 5, item: { ...first, id: 'C', call_id: 'cc', arguments: '{"c":3}' } },
    { type: 'response.output_item.done', output_index: 3, item: { ...first, id: 'B', call_id: 'cb', arguments: '{"b":2}' } },
    { type: 'response.completed', response: { status: 'completed', output: [] } },
  ]);
  expect(log.status).toBe('success');
  const events = sseData(raw);
  expect(events.filter((e) => e.type === 'content_block_start').map((e) => e.content_block.id ?? e.content_block.type))
    .toEqual(['A', 'cb', 'thinking', 'cc', 'text']);
  expect(events.filter((e) => e.type === 'content_block_delta').map(({ delta }) => delta.partial_json ?? delta.thinking ?? delta.text))
    .toEqual([first.arguments, '{"b":2}', 'plan', '{"c":3}', after.text]);
  expect(events.at(-1)?.type).toBe('message_stop');
});

it('Responses 参数归回已声明的工具时，Messages 不会让另一个工具分割连续正文', async () => {
  const a = { type: 'function_call', id: 'A', name: 'read' };
  const b = { ...a, id: 'B', call_id: 'cb' };
  const text = { type: 'response.output_text.delta', output_index: 1 };
  const { raw } = await replay('messages', 'responses', [
    { type: 'response.output_item.added', output_index: 0, item: a },
    { ...text, delta: 'x' },
    { type: 'response.output_item.added', output_index: 2, item: b },
    { type: 'response.function_call_arguments.delta', call_id: 'ca', delta: '{"a":1}' },
    { type: 'response.output_item.done', output_index: 0, item: { ...a, call_id: 'ca', arguments: '{"a":1}' } },
    { ...text, delta: 'y' },
    { type: 'response.output_item.done', output_index: 2, item: { ...b, arguments: '{"b":2}' } },
    { type: 'response.completed', response: { status: 'completed', output: [] } },
  ]);
  expect(messageBlocks(sseData(raw))).toEqual([
    { type: 'tool_use', id: 'A', name: 'read', input: { a: 1 } },
    { type: 'text', text: 'xy' },
    { type: 'tool_use', id: 'cb', name: 'read', input: { b: 2 } },
  ]);
});

it('Responses 终帧归位的函数输入有残缺后缀时，Messages 不关闭该工具或放行后文', async () => {
  const { raw, log } = await replay('messages', 'responses', [
    { type: 'response.output_item.done', output_index: 2, item: { type: 'function_call', id: 'A', name: 'read', arguments: '{"a":1}' } },
    { type: 'response.function_call_arguments.delta', call_id: 'cb', name: 'read', delta: '{"b":2}{' },
    { type: 'response.output_text.delta', output_index: 4, delta: after.text },
    { type: 'response.completed', response: { status: 'completed', output: [] } },
  ]);
  const events = sseData(raw);
  expect({
    status: log.status, stopped: events.filter((e) => e.type === 'content_block_stop').map((e) => e.index),
    finished: events.some((e) => e.type === 'message_stop'), after: raw.includes(after.text),
  }).toEqual({ status: 'failed', stopped: [0], finished: false, after: false });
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
