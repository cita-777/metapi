import { describe, expect, it, vi } from 'vitest';
import { isRecord, parseJsonSafe } from '../../../shared/values.js';
import { openAiChatStream } from '../../openai/chat/streamBridge.js';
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

describe('Messages 在工具调用之间输出思考和正文', () => {
  const start = (index: number, args: string) => ({
    index, id: `call_${index}`, type: 'function', function: { name: 'Skill', arguments: args },
  });
  const a = '{"a":1}';
  const b = '{"b":2}';
  const aStart = start(0, '{"a":');
  const aEnd = { index: 0, function: { arguments: '1}' } };
  const bStart = start(1, '{"b":');
  const bEnd = chat({ tool_calls: [{ index: 1, function: { arguments: '2}' } }] });
  const thinking = { reasoning_content: 'plan' };
  const text = { content: 'result' };

  function check(frames: unknown[], order: string[], inputs: Array<[number, string]>) {
    const upstream = [...frames, chat({}, 'tool_calls')];
    expect(toolBlocks(upstream)).toEqual(inputs);
    const events = upstream.flatMap(stream());
    const starts = events.filter((event) => event.type === 'content_block_start');
    expect(starts.map(({ content_block }) => content_block.id ?? content_block.type)).toEqual(order);
    expect(events.at(-2).delta.stop_reason).toBe('tool_use');
    expect(events.at(-1).type).toBe('message_stop');
  }

  it.each([
    { label: '新调用', first: start(0, a), mixed: [bStart] },
    { label: '旧调用尾段和新调用', first: aStart, mixed: [aEnd, bStart] },
    { label: '新调用和旧调用尾段', first: aStart, mixed: [bStart, aEnd] },
  ])('思考与$label同帧时仅在思考前续写原调用', ({ first, mixed }) => {
    check([
      chat({ tool_calls: [first] }),
      chat({ ...thinking, tool_calls: mixed }),
      bEnd,
    ], ['call_0', 'thinking', 'call_1'], [[0, a], [2, b]]);
  });

  describe.each([
    { kind: 'thinking', content: thinking },
    { kind: 'text', content: text },
  ])('排队调用等待连续的 $kind 结束', ({ kind, content }) => {
    it.each(['混合帧', '后续工具帧'])('第三个调用在%s出现时仍按声明顺序输出完整参数', (source) => {
      const third = start(2, '{}');
      const sameFrame = source === '混合帧';
      check([
        chat({ tool_calls: [aStart, bStart] }),
        chat({ ...content, tool_calls: sameFrame ? [aEnd, third] : [aEnd] }),
        chat(content),
        ...(sameFrame ? [] : [chat({ tool_calls: [third] })]),
        bEnd,
      ], ['call_0', kind, 'call_1', 'call_2'], [[0, a], [2, b], [3, '{}']]);
    });
  });

  it('redacted thinking 不提前排出未完成的工具，保留显式块索引', () => {
    check([
      chat({ tool_calls: [start(0, ''), bStart] }),
      { type: 'content_block_start', index: 1, content_block: { type: 'redacted_thinking', data: 'opaque' } },
      { type: 'content_block_stop', index: 1 },
      bEnd,
    ], ['call_0', 'redacted_thinking', 'call_1'], [[0, ''], [2, b]]);
  });

  it('恢复排队调用时，后一调用的等长分片不影响队首参数的完整性判断', () => {
    const frames = [
      chat({ tool_calls: [aStart, bStart] }),
      chat({ ...text, tool_calls: [aEnd] }),
      chat({ ...thinking, tool_calls: [{ index: 1, function: { arguments: '2}' } }] }),
      chat({ tool_calls: [start(2, '{}')] }),
    ];
    expect(frames.flatMap(stream()).some((event) => event.content_block?.id === 'call_2')).toBe(true);
    check(frames, ['call_0', 'text', 'thinking', 'call_1', 'call_2'], [[0, a], [3, b], [4, '{}']]);
  });

  it('正文同帧的新调用在正文之后接收后续参数，已完整的调用仍在正文之前输出', () => {
    check([
      chat({ ...text, tool_calls: [start(0, a), bStart] }),
      bEnd,
    ], ['call_0', 'text', 'call_1'], [[0, a], [2, b]]);
  });
});

function argumentDeltas(downstream: string, frames: unknown[]) {
  if (downstream === 'Messages') {
    const send = stream();
    return frames.map((payload) => send(payload).map((event) => event.delta?.partial_json).join(''));
  }
  const context = openAiChatStream.createContext('gpt-test');
  return frames.map((payload) => {
    const event = openAiChatStream.normalizeEvent(payload, context, 'gpt-test');
    const lines = openAiChatStream.serializeEvent(event, context);
    return openAiChatStream.pullSseEvents(lines.join('')).events
      .map(({ data }) => JSON.parse(data).choices[0].delta.tool_calls?.[0]?.function?.arguments)
      .join('');
  });
}

function snapshotFrames(source: string, delta: string, snapshot: unknown, custom = false) {
  const pos = { output_index: 0, item_id: call.id };
  const key = custom ? 'input' : 'arguments';
  const type = custom ? 'response.custom_tool_call_input' : 'response.function_call_arguments';
  const item = { ...call, type: custom ? 'custom_tool_call' : 'function_call', [key]: snapshot };
  return [
    { type: 'response.output_item.added', output_index: 0, item: { ...item, [key]: '' } },
    { type: type + '.delta', ...pos, delta },
    ...(source === 'arguments.done' ? [{ type: type + '.done', ...pos, [key]: snapshot }] : []),
    ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', output_index: 0, item }] : []),
    { type: 'response.completed', response: { status: 'completed', output: source === 'completed' ? [item] : [] } },
  ];
}

describe.each(['Messages', 'Chat'])('Responses 工具参数到 %s', (downstream) => {
  const read = (frames: unknown[]) => {
    if (downstream === 'Chat') return argumentDeltas(downstream, frames).join('');
    const blocks = toolBlocks(frames);
    expect(blocks).toHaveLength(1);
    return blocks[0][1];
  };
  it.each([
    ['custom_tool_call', 'input', 'ab', 'cd'],
    ['function_call', 'arguments', '{"skill":"', 'demo:review"}'],
  ])('%s 的 delta 事件只有累计快照时逐帧补差，完成时不重复', (type, field, prefix, suffix) => {
    const full = prefix + suffix;
    const item = { ...call, type, [field]: full };
    const event = `response.${type}_${field}`;
    const pos = { output_index: 0, item_id: item.id };
    const delta = { type: event + '.delta', ...pos };
    const frames = [
      { type: 'response.output_item.added', output_index: 0, item: { ...item, [field]: '' } },
      { ...delta, [field]: prefix },
      { ...delta, [field]: full },
      { ...delta, [field]: full },
      { type: event + '.done', ...pos, [field]: full },
      { type: 'response.completed', response: { status: 'completed', output: [item] } },
    ];
    const buffered = downstream === 'Messages' && type === 'custom_tool_call';
    const expected = buffered ? JSON.stringify({ value: full }) : full;
    expect(argumentDeltas(downstream, frames)).toEqual(buffered
      ? ['', '', '', '', expected, '']
      : ['', prefix, suffix, '', '', '']);
    expect(read(frames)).toBe(expected);
  });

  it.each([['custom_tool_call', 'input'], ['function_call', 'arguments']])(
    '%s 优先追加显式 delta，包括空片和相邻的相同片段',
    (type, field) => {
      const full = calls[1].arguments;
      const parts = [full.slice(0, -2), '', '}', '}'];
      const frames = parts.map((delta) => ({
        type: `response.${type}_${field}.delta`, output_index: 0, item_id: call.id, delta, [field]: full,
      }));
      const custom = downstream === 'Messages' && type === 'custom_tool_call';
      const input = custom ? [
        ...frames,
        { type: 'response.custom_tool_call_input.done', output_index: 0, item_id: call.id, input: full },
      ] : frames;
      if (downstream === 'Messages') {
        // 无名时先等待。完成帧不补参数，仍需交付所有显式分片。
        const done = { type: 'response.completed', response: { status: 'completed', output: [] } };
        expect(argumentDeltas(downstream, [...input, done])).toEqual([...input.map(() => ''), full]);
      }
      const ready = downstream === 'Messages'
        ? [{ ...input[0], name: call.name }, ...input.slice(1)]
        : input;
      expect(argumentDeltas(downstream, ready)).toEqual(custom ? ['', '', '', '', full] : parts);
    },
  );

  const original = '{"city": "Paris", "query": {"ids": [1, 2], "name": "你好"}}';
  const expected = { city: 'Paris', query: { ids: [1, 2], name: '你好' } };
  it.each(['arguments.done', 'output_item.done', 'completed'])('%s 的空对象补齐纯空白增量，保留已有参数', (source) => {
    expect(JSON.parse(read(snapshotFrames(source, ' \t', '{}')))).toEqual({});
    expect(read(snapshotFrames(source, original, '{}'))).toBe(original);
  });

  it.each([
    { source: 'arguments.done', format: '对象', snapshot: expected },
    { source: 'arguments.done', format: '尾部空白', snapshot: original + ' \n' },
    { source: 'output_item.done', format: '重排键', snapshot: '{"query":{"name":"你好","ids":[1,2]},"city":"Paris"}' },
    { source: 'completed', format: '转义字符', snapshot: '{"city":"\\u0050aris","query":{"ids":[1,2],"name":"\\u4f60\\u597d"}}' },
  ])('$source 不重复输出相同参数 ($format)', ({ source, snapshot }) => {
    const raw = read(snapshotFrames(source, original, snapshot));
    expect(JSON.parse(raw)).toEqual(expected);
    expect(raw).toBe(original);
  });

  it.each(['arguments.done', 'output_item.done', 'completed'])('%s 保留自定义工具的原始文本差异', (source) => {
    const text = JSON.stringify(expected);
    const raw = read(snapshotFrames(source, original, text, true));
    expect(downstream === 'Messages' ? JSON.parse(raw).value : raw).toBe(original + text);
  });

  it('数组顺序变化或占位对象被改写时仍传递差异，前缀匹配时只传后缀', () => {
    const reordered = original.replace('[1, 2]', '[2, 1]');
    for (const [source, delta, snapshot] of [['arguments.done', original, reordered], ['output_item.done', '{}', original]]) {
      const frames = snapshotFrames(source, delta, snapshot);
      expect(argumentDeltas(downstream, frames).join('')).toBe(delta + snapshot);
      if (downstream === 'Messages') {
        // 两份相邻的对象仍要原样转发，但它们不是一个可执行的工具输入。
        const types = frames.flatMap(stream()).map((event) => event.type);
        expect(types).not.toContain('content_block_stop');
        expect(types).not.toContain('message_stop');
      }
    }
    expect(read(snapshotFrames('completed', original.slice(0, 8), original))).toBe(original);
  });
});

it('函数参数前缀匹配无需解析 JSON，函数和自定义工具各在完成时解析一次', () => {
  const prefix = args.slice(0, 2);
  const tail = '{ "skill": "demo:review" }';
  const inputs = new Set([prefix, args, args + '\n', args + tail]);
  const parse = vi.spyOn(JSON, 'parse');
  const parsedInputs = () => parse.mock.calls.map(([json]) => json).filter((json) => inputs.has(json));
  try {
    for (const [frames, expected] of [
      [snapshotFrames('arguments.done', prefix, args), args],
      [snapshotFrames('output_item.done', args, args), args],
      [snapshotFrames('completed', args, args + '\n'), args],
      [snapshotFrames('completed', args, tail, true), args + tail],
    ] as const) {
      parse.mockClear();
      const context = messages.createStreamContext('gpt-test');
      const downstream = messages.createDownstreamContext();
      for (const payload of frames) {
        const event = messages.transformStreamEvent(payload, context, 'gpt-test');
        if (payload.type === 'response.completed') expect(parsedInputs()).toEqual([]);
        messages.serializeStreamEvent(event, context, downstream);
      }
      expect(parsedInputs()).toEqual([expected]);
    }
  } finally {
    parse.mockRestore();
  }
});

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

  it('逐字符或分段接收嵌套对象时，切换时机与每片解析完整前缀一致', () => {
    const raw = ' \n' + JSON.stringify({
      text: '未闭合 { [、引号 "、反斜杠 \\、右括号 }、中',
      items: [{ text: 'a\\"b' }, { nested: { ids: [1, 2] } }],
    }).replace('中', '\\u4e2d') + ' \t';
    for (const width of [1, 2, 3, 7, 16, raw.length]) {
      for (const startAt of [0, raw.indexOf('\\"') + 1, raw.indexOf('\\u') + 3, raw.lastIndexOf('}') + 1]) {
        const send = stream();
        send(before);
        send(start(0));
        let prefix = raw.slice(0, startAt);
        if (prefix) send(delta(0, prefix));
        const check = (events: ReturnType<typeof send>) => {
          const switched = events.some((e) => e.type === 'content_block_start' && e.content_block.id === calls[1].call_id);
          const complete = prefix.trimEnd().endsWith('}') && isRecord(parseJsonSafe(prefix));
          expect(switched, JSON.stringify({ width, startAt, prefix })).toBe(complete);
          return switched;
        };
        let switched = check(send(start(1)));
        while (!switched && prefix.length < raw.length) {
          const part = raw.slice(prefix.length, prefix.length + width);
          prefix += part;
          switched = check(send(delta(0, part)));
        }
        expect(switched).toBe(true);
      }
    }
  });
});

it('仅在有调用等待并且顶层对象闭合时解析一次，不反复解析数组元素的前缀', () => {
  const context = messages.createStreamContext('gpt-test');
  const downstream = messages.createDownstreamContext();
  const send = (index: number, argumentsDelta: string) => messages.serializeStreamEvent({
    toolCallDeltas: [{ index, argumentsDelta }],
  }, context, downstream);
  const entries = Array.from({ length: 256 }, (_, n) => JSON.stringify({ n }));
  const parse = vi.spyOn(JSON, 'parse');
  try {
    send(0, '{"items":[' + entries[0]);
    expect(parse).not.toHaveBeenCalled();
    send(1, '{}');
    for (const entry of entries.slice(1)) send(0, ',' + entry);
    send(0, ']}');
    expect(parse).toHaveBeenCalledTimes(1);
    expect(parse).toHaveBeenCalledWith('{"items":[' + entries.join(',') + ']}');
  } finally {
    parse.mockRestore();
  }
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

it('custom_tool_call 的相邻相同分片收全后输出一次，各完成事件都不再追加', () => {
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
    .toEqual([undefined, undefined, undefined, undefined, item.input, undefined, undefined]);
  expect(toolBlocks(frames)).toEqual([[0, item.input]]);
});

it.each(['arguments.done', 'output_item.done', 'completed'])('Responses 声明时的空对象不覆盖 %s 才出现的完整参数', (source) => {
  const item = { ...call, arguments: args };
  expect(toolBlocks([
    { type: 'response.output_item.added', output_index: 0, item: { ...call, arguments: '{}' } },
    ...(source === 'arguments.done' ? [{ type: 'response.function_call_arguments.done', item_id: call.id, arguments: args }] : []),
    ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', output_index: 0, item }] : []),
    { type: 'response.completed', response: { status: 'completed', output: source === 'completed' ? [item] : [] } },
  ])).toEqual([[0, args]]);
});

it('Responses 已交付真实参数后忽略空的完成快照', () => {
  const item = { ...call, arguments: '{}' };
  expect(toolBlocks([
    { type: 'response.output_item.added', output_index: 0, item },
    { type: 'response.function_call_arguments.delta', item_id: call.id, delta: args },
    { type: 'response.function_call_arguments.done', item_id: call.id, arguments: '{}' },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: { status: 'completed', output: [item] } },
  ])).toEqual([[0, args]]);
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

describe('Responses 自定义工具到 Messages', () => {
  const custom = { ...call, type: 'custom_tool_call' };
  const pos = { output_index: 0, item_id: custom.id };

  it.each(['input.done', 'output_item.done', 'completed'])('JSON 形状的前缀等待 %s 才确定输入', (source) => {
    const prefix = '{"a":1}';
    const raw = prefix + ' tail';
    const item = { ...custom, input: raw };
    const frames = [
      { type: 'response.output_item.added', output_index: 0, item: { ...custom, input: '' } },
      { type: 'response.custom_tool_call_input.delta', ...pos, delta: prefix },
      { type: 'response.output_item.added', output_index: 1, item: calls[1] },
      { type: 'response.custom_tool_call_input.delta', ...pos, delta: ' tail' },
      ...(source === 'input.done' ? [{ type: 'response.custom_tool_call_input.done', ...pos, input: raw }] : []),
      ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', output_index: 0, item }] : []),
      { type: 'response.completed', response: { status: 'completed', output: [item, calls[1]] } },
    ];
    const chunks = frames.map(stream());
    expect(chunks.slice(0, 4).flat().some((e) => e.type === 'content_block_stop' || e.delta?.partial_json)).toBe(false);
    expect(chunks[4].some((e) => e.content_block?.id === calls[1].call_id)).toBe(true);
    expect(toolBlocks(frames)).toEqual([[0, JSON.stringify({ value: raw })], [1, calls[1].arguments]]);
  });

  it.each(['42', '"x"', 'true', 'null', '[1]', ' text\n', '  ', '', '{"a":1}'])(
    '流式与非流式都将 %j 转成对象并保留原文',
    (raw) => {
      const item = { ...custom, input: raw };
      const response = { object: 'response', status: 'completed', output: [item] };
      const expected = raw === '{"a":1}' ? { a: 1 } : { value: raw };
      const completed = { type: 'response.completed', response };
      for (const payload of [response, completed]) {
        const final = messages.transformFinalResponse(payload, 'gpt-test');
        expect(messages.serializeFinalResponse(final, undefined).content).toEqual([
          { type: 'tool_use', id: custom.call_id, name: custom.name, input: expected },
        ]);
      }
      expect(toolBlocks([completed])).toEqual([[0, JSON.stringify(expected)]]);
    },
  );
});

it('完整的函数输入立即放行等待的内容，工具之间的正文和思考不等结束帧', () => {
  const send = stream();
  expect(send(chat({ content: 'before' }))).toContainEqual(expect.objectContaining({ delta: { type: 'text_delta', text: 'before' } }));
  send(chat({ tool_calls: [{ index: 0, function: { arguments: '{"a":' } }] }));
  expect(send(chat({ reasoning_content: 'plan' }))).toEqual([]);
  expect(send(chat({ tool_calls: [{ index: 0, function: { arguments: '1}' } }] })))
    .toMatchObject([
      { delta: { partial_json: '1}' } }, { type: 'content_block_stop' },
      { content_block: { type: 'thinking' } }, { delta: { thinking: 'plan' } },
    ]);
  expect(send(chat({ content: 'after' })).at(-1)?.delta).toEqual({ type: 'text_delta', text: 'after' });
});

it('独立的思考与正文等待正在接收的 custom 输入，正常结束时也可确认原文', () => {
  const custom = { ...call, type: 'custom_tool_call' };
  const pos = { output_index: 0, item_id: custom.id };
  const send = stream();
  send({ type: 'response.output_item.added', output_index: 0, item: { ...custom, input: '' } });
  send({ type: 'response.custom_tool_call_input.delta', ...pos, delta: '{}' });
  expect(send({ type: 'response.reasoning_summary_text.delta', output_index: 1, delta: 'plan' })).toEqual([]);
  expect(send({ type: 'response.output_text.delta', output_index: 2, delta: 'text' })).toEqual([]);
  send({ type: 'response.custom_tool_call_input.delta', ...pos, delta: ' tail' });
  const end = send({ type: 'response.completed', response: { status: 'completed', output: [] } });
  expect(end.filter((e) => e.type === 'content_block_delta').map((e) => e.delta)).toEqual([
    { type: 'input_json_delta', partial_json: JSON.stringify({ value: '{} tail' }) },
    { type: 'thinking_delta', thinking: 'plan' },
    { type: 'text_delta', text: 'text' },
  ]);
});

it('后到的完整工具不能越过等待首个调用的正文', () => {
  const frames = [
    chat({ tool_calls: [{ index: 0, id: 'call_a', function: { arguments: '{"a":' } }] }),
    chat({ content: 'before' }),
    chat({ tool_calls: [{ index: 1, id: 'call_b', function: { arguments: '{"b":2}' } }] }),
    chat({ tool_calls: [{ index: 0, function: { arguments: '1}' } }] }),
    chat({}, 'tool_calls'),
  ];
  expect(toolBlocks(frames)).toEqual([[0, '{"a":1}'], [2, '{"b":2}']]);
  const starts = frames.flatMap(stream()).filter((e) => e.type === 'content_block_start');
  expect(starts.map((e) => e.content_block.id ?? e.content_block.type)).toEqual(['call_a', 'text', 'call_b']);
});

it.each([{ id: call.id }, { name: call.name }])('Responses 中断时，正文和思考不能越过仅有 %j 的工具', (identity) => {
  const item = { type: 'function_call', ...identity, arguments: args };
  const events = [
    { type: 'response.output_item.added', output_index: 0, item },
    { type: 'response.reasoning_summary_text.delta', output_index: 1, delta: 'plan' },
    { type: 'response.output_text.delta', output_index: 2, delta: 'after' },
    { type: 'response.failed', response: { status: 'failed', error: { message: 'interrupted' } } },
  ].flatMap(stream());
  expect(events.map((e) => e.type)).toEqual(['message_start']);
});
