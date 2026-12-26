import { describe, expect, it } from 'vitest';
import { anthropicMessagesTransformer as messages } from './index.js';

const input = { skill: 'demo:review' };
const args = JSON.stringify(input);
const call = { type: 'function_call', id: 'fc_a', call_id: 'call_a', name: 'Skill' };

function stream() {
  const context = messages.createStreamContext('gpt-test');
  const downstream = messages.createDownstreamContext();
  return (payload: unknown) => {
    const event = messages.transformStreamEvent(payload, context, 'gpt-test');
    const lines = messages.serializeStreamEvent(event, context, downstream);
    return messages.pullSseEvents(lines.join('')).events.map(({ data }) => JSON.parse(data));
  };
}

// 对每个结束的工具块单独核对参数，避免按索引合并掩盖提前关闭又重开的空块。
function toolBlocks(upstream: unknown[]) {
  const blocks: Array<[number, string]> = [];
  let active: { index: number; type: string } | undefined;
  let nextIndex = 0;
  let json = '';
  for (const event of upstream.flatMap(stream())) {
    if (event.type === 'content_block_start') {
      expect(active).toBeUndefined();
      expect(event.index).toBe(nextIndex++);
      active = { index: event.index, type: event.content_block.type };
      json = '';
    } else if (event.type === 'content_block_delta') {
      expect(event.index).toBe(active?.index);
      if (event.delta.type === 'input_json_delta') {
        expect(active?.type).toBe('tool_use');
        json += event.delta.partial_json;
      }
    } else if (event.type === 'content_block_stop') {
      expect(event.index).toBe(active?.index);
      if (active?.type === 'tool_use') blocks.push([event.index, json]);
      active = undefined;
    }
  }
  expect(active).toBeUndefined();
  return blocks;
}

it('Responses 的完成事件不重复发送已流出的工具参数', () => {
  const pos = { output_index: 0, item_id: call.id };
  const item = { ...call, arguments: args, status: 'completed' };
  expect(toolBlocks([
    { type: 'response.output_item.added', output_index: 0, item: { ...call, arguments: '' } },
    { type: 'response.function_call_arguments.delta', ...pos, delta: args.slice(0, 2) },
    { type: 'response.function_call_arguments.delta', ...pos, delta: args.slice(2) },
    { type: 'response.function_call_arguments.done', ...pos, arguments: args },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: { status: 'completed', output: [item] } },
  ])).toEqual([[0, args]]);
});

it('Chat 并行工具先声明后传参时每个调用只结束一个完整块', () => {
  const tools = [0, 1].map((index) => ({
    index, id: `call_${index}`, type: 'function', function: { name: 'Skill', arguments: '' },
  }));
  const other = '{"skill":"demo:setup"}';
  expect(toolBlocks([
    { choices: [{ index: 0, delta: { tool_calls: tools } }] },
    { choices: [{ index: 0, delta: { tool_calls: [
      { index: 0, function: { arguments: args } },
      { index: 1, function: { arguments: other } },
    ] } }] },
    { choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] },
  ])).toEqual([[0, args], [1, other]]);
});

it('Responses 兼容上游直接返回参数对象时保留工具输入', () => {
  const final = messages.transformFinalResponse({
    object: 'response', status: 'completed', output: [{ ...call, arguments: input }],
  }, 'gpt-test');
  expect(messages.serializeFinalResponse(final, undefined).content).toEqual([
    { type: 'tool_use', id: call.call_id, name: call.name, input },
  ]);
});

const inputs = [
  { skill: '测试😀', args: '引号 "、反斜杠 \\ 和 }' },
  { request: { ids: [2, 7], scope: { kind: 'small' } } },
  { skill: 'demo:setup' },
];
const calls = inputs.map((value, i) => ({
  type: 'function_call', id: 'fc_' + i, call_id: 'call_' + i,
  name: i === 1 ? 'Nested' : 'Skill', arguments: JSON.stringify(value), status: 'completed',
}));

function chat(delta: Record<string, unknown>, finish_reason: string | null = null) {
  return { choices: [{ index: 0, delta, finish_reason }] };
}

describe.each(['Chat', 'Responses'])('%s 到 Messages', (protocol) => {
  const isChat = protocol === 'Chat';
  const position = (i: number) => ({ output_index: i + 1, item_id: calls[i].id });
  const start = (i: number) => isChat
    ? chat({ tool_calls: [{ index: i, id: calls[i].call_id, function: { name: calls[i].name, arguments: '' } }] })
    : { type: 'response.output_item.added', output_index: i + 1, item: { ...calls[i], status: 'in_progress', arguments: '' } };
  const delta = (i: number, part: string) => isChat
    ? chat({ tool_calls: [{ index: i, function: { arguments: part } }] })
    : { type: 'response.function_call_arguments.delta', ...position(i), delta: part };
  const done = (i: number) => isChat ? [] : [
    { type: 'response.function_call_arguments.done', ...position(i), arguments: calls[i].arguments },
    { type: 'response.output_item.done', output_index: i + 1, item: calls[i] },
  ];
  const before = isChat ? chat({ reasoning_content: 'plan' })
    : { type: 'response.reasoning_summary_text.delta', output_index: 0, delta: 'plan' };
  const after = (count: number) => isChat ? [chat({ content: 'result' }), chat({}, 'tool_calls')] : [
    { type: 'response.output_text.delta', output_index: count + 1, delta: 'result' },
    { type: 'response.completed', response: { status: 'completed', output: [
      { type: 'reasoning', summary: [{ type: 'summary_text', text: 'plan' }] },
      ...calls.slice(0, count),
      { type: 'message', content: [{ type: 'output_text', text: 'result' }] },
    ] } },
  ];

  it.each([2, 3])('先声明 %i 个工具，分片交错、逆序完成时按声明顺序各输出一块', (count) => {
    const ids = calls.slice(0, count).map((_, index) => index);
    const frames = [
      before,
      ...ids.map(start),
      ...ids.map((i) => delta(i, calls[i].arguments.slice(0, -1))),
      ...[...ids].reverse().flatMap((i) => [delta(i, '}'), ...done(i)]),
      ...after(count),
    ];
    const events = frames.flatMap(stream());
    const starts = events.filter((event) => event.type === 'content_block_start');
    expect(starts.map((event) => event.content_block)).toMatchObject([
      { type: 'thinking' },
      ...ids.map((i) => ({ type: 'tool_use', name: calls[i].name, id: calls[i].call_id, input: {} })),
      { type: 'text' },
    ]);
    expect(events.at(-2).delta.stop_reason).toBe('tool_use');
    expect(toolBlocks(frames).map(([index, raw]) => [index, JSON.parse(raw)])).toEqual(
      ids.map((i) => [i + 1, inputs[i]]),
    );
  });

  it.each([false, true])('顺序传参逐片实时输出，提前声明下一工具为 %s', (declareEarly) => {
    const send = stream();
    send(before);
    if (declareEarly) {
      for (const i of calls.keys()) send(start(i));
    }
    for (const [i, item] of calls.entries()) {
      if (!declareEarly) send(start(i));
      for (const part of [item.arguments.slice(0, -1), '}']) {
        const emitted = send(delta(i, part)).filter((event) => event.delta?.type === 'input_json_delta');
        expect(emitted).toMatchObject([{ index: i + 1, delta: { partial_json: part } }]);
      }
      for (const frame of done(i)) expect(send(frame)).toEqual([]);
    }
    expect(after(calls.length).flatMap(send).at(-1).type).toBe('message_stop');
  });

  it('切换时立即发出已缓存的前缀，后续片段继续实时输出', () => {
    const send = stream();
    send(before);
    send(start(0));
    send(delta(0, calls[0].arguments.slice(0, -1)));
    expect(send(start(1))).toEqual([]);
    const prefix = calls[1].arguments.slice(0, -1);
    expect(send(delta(1, prefix))).toEqual([]);
    expect(send(delta(0, '}'))).toMatchObject([
      { type: 'content_block_delta', index: 1, delta: { partial_json: '}' } },
      { type: 'content_block_stop', index: 1 },
      { type: 'content_block_start', index: 2, content_block: { id: calls[1].call_id } },
      { type: 'content_block_delta', index: 2, delta: { partial_json: prefix } },
    ]);
    expect(send(delta(1, '}'))).toMatchObject([{ index: 2, delta: { partial_json: '}' } }]);
  });
});

it.each(['arguments.done', 'output_item.done', 'completed'])('Responses 仅通过 %s 补齐缺失的后缀', (source) => {
  const pos = { output_index: 0, item_id: call.id };
  const item = { ...call, arguments: args };
  const completed = { type: 'response.completed', response: { status: 'completed', output: [item] } };
  expect(toolBlocks([
    { type: 'response.output_item.added', output_index: 0, item: { ...call, arguments: '' } },
    { type: 'response.function_call_arguments.delta', ...pos, delta: args.slice(0, 2) },
    ...(source === 'arguments.done' ? [{ type: 'response.function_call_arguments.done', ...pos, arguments: args }] : []),
    ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', output_index: 0, item }] : []),
    completed,
  ])).toEqual([[0, args]]);
});

it('custom_tool_call 的相邻相同分片原样输出，各完成事件都不再追加', () => {
  const item = { ...call, type: 'custom_tool_call', id: 'ct_a', input: calls[1].arguments };
  const pos = { output_index: 0, item_id: item.id };
  const fragments = [item.input.slice(0, -2), '}', '}'];
  const frames = [
    { type: 'response.output_item.added', output_index: 0, item: { ...item, input: '' } },
    ...fragments.map((delta) => ({ type: 'response.custom_tool_call_input.delta', ...pos, delta })),
    { type: 'response.custom_tool_call_input.done', ...pos, input: item.input },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: { status: 'completed', output: [item] } },
  ];
  const send = stream();
  expect(frames.map((frame) => send(frame).find((event) => event.delta?.partial_json)?.delta.partial_json))
    .toEqual([undefined, ...fragments, undefined, undefined, undefined]);
  expect(toolBlocks(frames)).toEqual([[0, item.input]]);
});

it('真实空对象实时输出一次，不补造 skill', () => {
  const send = stream();
  const pos = { output_index: 0, item_id: call.id };
  send({ type: 'response.output_item.added', output_index: 0, item: { ...call, arguments: '' } });
  expect(send({ type: 'response.function_call_arguments.delta', ...pos, delta: '{}' }))
    .toMatchObject([{ type: 'content_block_delta', index: 0, delta: { partial_json: '{}' } }]);
  expect(send({ type: 'response.function_call_arguments.done', ...pos, arguments: '{}' })).toEqual([]);
});

it('completed 同时补参数和推理摘要时，先完成已打开的工具块', () => {
  const item = { ...call, arguments: args };
  expect(toolBlocks([
    { type: 'response.output_item.added', output_index: 0, item: { ...call, arguments: '' } },
    { type: 'response.function_call_arguments.delta', output_index: 0, item_id: call.id, delta: args.slice(0, 2) },
    { type: 'response.completed', response: { status: 'completed', output: [
      item, { type: 'reasoning', summary: [{ type: 'summary_text', text: 'result' }] },
    ] } },
  ])).toEqual([[0, args]]);
});

it('Chat 首个调用没有参数时，在后续文本前排出等待的工具', () => {
  expect(toolBlocks([
    chat({ tool_calls: [
      { index: 0, id: 'call_empty', function: { name: 'Empty', arguments: '' } },
      { index: 1, id: call.call_id, function: { name: call.name, arguments: args } },
    ] }),
    chat({ content: 'result' }),
    chat({}, 'tool_calls'),
  ])).toEqual([[0, ''], [1, args]]);
});

it('Chat 对象参数和包含自定义工具的 Responses 完整响应都保留嵌套输入', () => {
  expect(toolBlocks([
    chat({ tool_calls: [{ index: 0, id: call.call_id, function: { name: call.name, arguments: inputs[1] } }] }),
    chat({}, 'tool_calls'),
  ])).toEqual([[0, calls[1].arguments]]);
  const final = messages.transformFinalResponse({
    object: 'response', status: 'completed', output: [
      { ...call, arguments: args },
      { type: 'custom_tool_call', name: 'Nested', id: 'ct_b', call_id: 'call_b', input: inputs[1] },
    ],
  }, 'gpt-test');
  expect(messages.serializeFinalResponse(final, undefined).content).toEqual([
    { type: 'tool_use', id: call.call_id, name: call.name, input },
    { type: 'tool_use', id: 'call_b', name: 'Nested', input: inputs[1] },
  ]);
});
