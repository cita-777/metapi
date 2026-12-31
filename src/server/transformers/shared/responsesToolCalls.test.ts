import { describe, expect, it } from 'vitest';
import { anthropicMessagesStream } from '../anthropic/messages/streamBridge.js';
import {
  createClaudeDownstreamContext,
  createStreamTransformContext,
  normalizeUpstreamFinalResponse,
  normalizeUpstreamStreamEvent,
  pullSseEventsWithDone,
  serializeNormalizedStreamEvent,
} from './chatFormatsCore.js';

function createChatToolStream() {
  const context = createStreamTransformContext('test');
  const downstream = createClaudeDownstreamContext();
  const send = (payload: object) => {
    const event = normalizeUpstreamStreamEvent(payload, context, 'test');
    serializeNormalizedStreamEvent('openai', event, context, downstream);
    return event.toolCallDeltas;
  };
  return { context, send };
}

function streamChatTools(...payloads: object[]) {
  const { context, send } = createChatToolStream();
  for (const payload of payloads) send(payload);
  return Object.values(context.toolCalls);
}

describe('Responses 工具调用', () => {
  it.each(['completed', 'incomplete', 'failed'])('Responses %s 仅在确认完成后补发尚无实质参数的声明', (status) => {
    const context = createStreamTransformContext('test');
    const send = (payload: object) => normalizeUpstreamStreamEvent(payload, context, 'test');
    const items = ['{}', {}, '', ' ', '{}'].map((args, i) => ({
      type: 'function_call', id: 'fc_' + i, call_id: 'call_' + i, name: 'read', arguments: args,
    }));
    for (const [output_index, item] of items.entries()) {
      const added = send({ type: 'response.output_item.added', output_index, item });
      expect(added.toolCallDeltas?.[0]?.argumentsDelta).toBeUndefined();
    }
    send({ type: 'response.function_call_arguments.delta', output_index: 1, delta: ' ' });
    send({ type: 'response.function_call_arguments.delta', output_index: 4, delta: '{"x":1}' });
    const end = { type: 'response.' + status, response: { status, output: [] } };
    expect(send(end).toolCallDeltas).toEqual(status === 'completed'
      ? [{ index: 0, argumentsDelta: '{}' }, { index: 1, argumentsDelta: '{}' }] : undefined);
    expect(send(end).toolCallDeltas).toBeUndefined();
  });

  it('Responses 终帧只补第二个调用的真实参数时，第一个调用仍使用声明的空对象', () => {
    const { context, send } = createChatToolStream();
    const items = [0, 1].map((index) => ({
      type: 'function_call', id: 'fc_' + index, call_id: 'call_' + index, name: 'read', arguments: '{}',
    }));
    for (const [output_index, item] of items.entries()) {
      send({ type: 'response.output_item.added', output_index, item });
    }
    const event = normalizeUpstreamStreamEvent({
      type: 'response.completed', response: { output: [{ ...items[1], arguments: '{"x":1}' }] },
    }, context, 'test');
    expect(event.toolCallDeltas?.sort((a, b) => a.index - b.index)).toEqual([
      { index: 0, argumentsDelta: '{}' }, { index: 1, argumentsDelta: '{"x":1}' },
    ]);
  });

  it('Responses 整包和仅有终帧时按工具类型选择参数，过滤其他输出仍保留原始调用 ID', () => {
    const response = { object: 'response', status: 'completed', output: [
      { type: 'message', content: [{ type: 'output_text', text: 'ok' }] },
      { type: 'custom_tool_call', call_id: 'custom', id: 'ct', name: 'write', input: '  raw\n', arguments: '{}' },
      { type: 'function_call', name: 'read', arguments: { page: 1 }, input: 'stale' },
      { type: 'custom_tool_call', id: 'empty', name: 'clear', input: '', arguments: 'stale' },
    ] };
    expect(normalizeUpstreamFinalResponse(response, 'test').toolCalls).toEqual([
      { id: 'custom', name: 'write', arguments: '  raw\n' },
      { id: 'call_2', name: 'read', arguments: '{"page":1}' },
      { id: 'empty', name: 'clear', arguments: '' },
    ]);
    const end = { type: 'response.completed', response };
    expect(normalizeUpstreamStreamEvent(end, createStreamTransformContext('test'), 'test').toolCallDeltas).toEqual([
      { index: 0, id: 'custom', name: 'write', argumentsDelta: '  raw\n' },
      { index: 1, id: 'call_2', name: 'read', argumentsDelta: '{"page":1}' },
      { index: 2, id: 'empty', name: 'clear' },
    ]);
  });

  it.each([
    { type: 'custom_tool_call', input: 'raw', arguments: '{}', expected: 'raw' },
    { type: 'function_call', arguments: { page: 1 }, input: 'stale', expected: '{"page":1}' },
    { type: 'custom_tool_call', arguments: 'legacy', expected: 'legacy' },
    { type: 'custom_tool_call', arguments: '{}', expected: '{}' },
    { type: 'function_call', input: { page: 2 }, expected: '{"page":2}' },
  ])('Responses $type 在单项完成后不重复追加 $expected', ({ expected, ...fields }) => {
    const item = { ...fields, call_id: 'c', name: 'read' };
    const context = createStreamTransformContext('test');
    const send = (payload: object) => normalizeUpstreamStreamEvent(payload, context, 'test');
    const event = send({ type: 'response.output_item.done', output_index: 0, item });
    expect(event.toolCallDeltas).toEqual([{ index: 0, id: 'c', name: 'read', argumentsDelta: expected }]);
    serializeNormalizedStreamEvent('openai', event, context, createClaudeDownstreamContext());
    const end = send({ type: 'response.completed', response: { status: 'completed', output: [item] } });
    expect(end.toolCallDeltas).toBeUndefined();
  });

  it.each(['response.output_item.done', 'response.completed'])('Responses %s 的兼容字段只能补全已发参数的前缀', (type) => {
    const { context, send } = createChatToolStream();
    const output = [
      { type: 'custom_tool_call', call_id: 'raw', arguments: '{}' },
      { type: 'function_call', call_id: 'object', input: '{"other":2}' },
      { type: 'custom_tool_call', call_id: 'extend', arguments: 'raw{}' },
      { type: 'function_call', call_id: 'page', input: { page: 1 } },
    ];
    const parts = ['raw', '{"page":1}', 'raw', '{"page":'];
    for (const [output_index, item] of output.entries()) {
      const custom = item.type === 'custom_tool_call';
      send({
        type: custom ? 'response.custom_tool_call_input.delta' : 'response.function_call_arguments.delta',
        output_index, call_id: item.call_id, delta: parts[output_index],
      });
      if (type === 'response.output_item.done') send({ type, output_index, item });
    }
    send({ type: 'response.completed', response: { status: 'completed', output: type === 'response.completed' ? output : [] } });
    expect(Object.values(context.toolCalls).map((call) => call.arguments)).toEqual([
      'raw', '{"page":1}', 'raw{}', '{"page":1}',
    ]);
  });

  it.each(['B', 'call_B'])('Responses 终帧只补第二个工具时按原始条目 ID %s 追加到同一个工具', (secondId) => {
    const { context, send } = createChatToolStream();
    for (const [output_index, item_id] of ['A', secondId].entries()) {
      send({
        type: 'response.custom_tool_call_input.delta', output_index, item_id, delta: output_index ? 'B' : 'A',
      });
    }
    const output = [{ type: 'custom_tool_call', id: 'B', call_id: 'call_B', input: 'B!' }];
    const end = normalizeUpstreamStreamEvent({ type: 'response.completed', response: { status: 'completed', output } }, context, 'test');
    expect(end.toolCallDeltas).toEqual([{ index: 1, argumentsDelta: '!' }]);
  });

  it.each([
    ['A', 'shared', 'shared', 'call_B'],
    ['shared', 'call_A', 'B', 'shared'],
  ])('Responses 条目 %s 的调用 ID %s 与另一项跨字段重名时仍分别交付', (a, firstId, b, secondId) => {
    const first = { type: 'function_call', id: a, call_id: firstId, arguments: { a: 1 } };
    const second = { type: 'function_call', id: b, call_id: secondId, arguments: { b: 2 } };
    expect(streamChatTools(
      { type: 'response.output_item.done', output_index: 2, item: first },
      { type: 'response.output_item.done', item: second },
    )).toEqual([
      { id: firstId, arguments: '{"a":1}' }, { id: secondId, arguments: '{"b":2}' },
    ]);
  });

  it('Responses 用条目字段转发的调用 ID 不会占用后来同名的真实条目', () => {
    const first = { type: 'custom_tool_call', id: 'A', call_id: 'shared' };
    const second = { type: 'custom_tool_call', id: 'shared', call_id: 'call_B', input: 'b' };
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 2, item: first },
      { type: 'response.custom_tool_call_input.delta', item_id: 'shared', delta: 'a' },
      { type: 'response.output_item.done', item: second },
    )).toEqual([{ id: 'shared', arguments: 'a' }, { id: 'call_B', arguments: 'b' }]);
  });

  it.each([
    {
      type: 'function_call', declared: { id: 'fc_A' }, expected: 'fc_A',
      delta: { type: 'response.function_call_arguments.delta', call_id: 'call_A', delta: '{"page":1}' },
      snapshot: { arguments: { page: 1 } },
    },
    {
      type: 'custom_tool_call', declared: { call_id: 'call_A' }, expected: 'call_A',
      delta: { type: 'response.custom_tool_call_input.delta', item_id: 'fc_A', name: 'read', delta: 'raw' },
      snapshot: { input: 'raw' },
    },
  ])('Responses $type 缺少下标的参数增量可补齐唯一调用的另一种 ID', ({ type, declared, delta, snapshot, expected }) => {
    const item = { type, name: 'read', ...declared };
    const done = { ...item, id: 'fc_A', call_id: 'call_A', ...snapshot };
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item },
      delta,
      { type: 'response.output_item.done', item: done },
      { type: 'response.completed', response: { output: [done] } },
    )).toEqual([{ id: expected, name: 'read', arguments: delta.delta }]);
    for (const output_index of [0, 4]) {
      expect(streamChatTools(
        { type: 'response.output_item.added', item: { type, ...declared } },
        { ...delta, output_index, name: undefined, delta: delta.delta.slice(0, 1) },
        { type: delta.type, output_index, name: 'read', delta: delta.delta.slice(1) },
        { type: 'response.output_item.done', output_index, item: { type, id: 'fc_A', call_id: 'call_A' } },
      )).toEqual([{ id: expected, name: 'read', arguments: delta.delta }]);
    }
  });

  it('Responses 重复终帧能识别仅在终帧出现的工具，重排后只补新调用', () => {
    const stream = createChatToolStream();
    const send = (output: object[]) => stream.send({ type: 'response.completed', response: { output } });
    const a = { type: 'function_call', call_id: 'call_A', name: 'read', arguments: { page: 1 } };
    const b = { type: 'custom_tool_call', id: 'ct_B', name: 'write', input: 'raw' };
    const c = { ...b, id: 'ct_C', input: 'next' };
    expect(send([a, b])).toEqual([
      { index: 0, id: 'call_A', name: 'read', argumentsDelta: '{"page":1}' },
      { index: 1, id: 'ct_B', name: 'write', argumentsDelta: 'raw' },
    ]);
    expect(send([a, b])).toBeUndefined();
    expect(send([b, c, a])).toEqual([{ index: 2, id: 'ct_C', name: 'write', argumentsDelta: 'next' }]);
  });

  it.each([
    { type: 'function_call', field: 'arguments', value: '{}' },
    { type: 'custom_tool_call', field: 'input', value: 'raw' },
  ])('Responses 重放匿名 $type 保留同帧内的独立调用，仍交付新增的带 ID 工具', ({ type, field, value }) => {
    const { context, send } = createChatToolStream();
    const item = { type, name: 'read', [field]: value };
    const end = (...output: object[]) => send({ type: 'response.completed', response: { id: 'resp', status: 'completed', output } });
    expect(end(item)).toEqual([{ index: 0, id: 'call_0', name: 'read', argumentsDelta: value }]);
    expect(end({ ...item })).toBeUndefined();
    const real = { ...item, call_id: 'call_0' };
    expect(end(item, item, real)).toEqual([
      { index: 1, id: 'call_1', name: 'read', argumentsDelta: value },
      { index: 2, id: 'call_0', name: 'read', argumentsDelta: value },
    ]);
    expect(end(item, item, real)).toBeUndefined();
    expect(end({ ...item, [field]: 'next' })).toEqual([{ index: 3, id: 'call_0_1', name: 'read', argumentsDelta: 'next' }]);
    expect(context.nextResponsesToolCallIndex).toBe(4);
  });

  it.each([0, 1, undefined])('Responses 匿名工具不能复用压缩终帧已由真实 ID 认领的下标 %s', (output_index) => {
    const item = { type: 'function_call', name: 'read' };
    const b = { ...item, id: 'B', call_id: 'cb', arguments: '{"b":2}' };
    const c = { ...item, arguments: '{"c":3}' };
    const end = { type: 'response.completed', response: { output: output_index ? [b, c] : [c, b] } };
    expect(streamChatTools({ type: 'response.output_item.done', output_index, item: b }, end, end)).toEqual([
      { id: 'cb', name: 'read', arguments: b.arguments },
      { id: 'call_' + (output_index ?? 0), name: 'read', arguments: c.arguments },
    ]);
  });

  it('Responses 生成的匿名 ID 避开同帧及已交付的真实调用 ID', () => {
    const item = { type: 'function_call', name: 'read', arguments: '{"a":1}' };
    const known = { ...item, call_id: 'call_0', arguments: '{"b":2}' };
    const end = { type: 'response.completed', response: { output: [item, known] } };
    expect(streamChatTools(end, end).map((tool) => tool.id)).toEqual(['call_0_1', 'call_0']);
    expect(normalizeUpstreamFinalResponse(end.response, 'test').toolCalls.map((tool) => tool.id)).toEqual(['call_0_1', 'call_0']);
    for (const output_index of [0, undefined]) {
      expect(streamChatTools(
        { type: 'response.output_item.done', output_index, item: known },
        { type: 'response.completed', response: { output: [item] } },
      )).toEqual([
        { id: 'call_0', name: 'read', arguments: known.arguments },
        { id: 'call_0_1', name: 'read', arguments: item.arguments },
      ]);
    }
  });

  it.each([
    { type: 'function_call', initial: ' \t', expected: [' \t{"a":1}'] },
    { type: 'function_call', initial: '{}', expected: ['{}', '{"a":1}'] },
    { type: 'custom_tool_call', initial: ' \t', expected: [' \t', '{"a":1}'] },
  ])('Responses 匿名快照只可补齐函数的纯空白参数，$type 已交付 $initial', ({ type, initial, expected }) => {
    const field = type === 'function_call' ? 'arguments' : 'input';
    const item = { type, name: 'read' };
    expect(streamChatTools(
      { type: 'response.output_item.done', item: { ...item, call_id: 'ca', [field]: initial } },
      { type: 'response.completed', response: { output: [{ ...item, [field]: '{"a":1}' }] } },
    ).map((tool) => tool.arguments)).toEqual(expected);
  });

  it.each([{ arguments: '{ "b": 2, "a": 1 }' }, { arguments: '{}' }, { arguments: ' \t' }, { input: '{"other":1}' }])(
    'Responses 匿名终帧的等价参数或兼容占位 %o 不新增已完成的调用', (fields) => {
      const item = { type: 'function_call', name: 'read' };
      const known = { ...item, call_id: 'ca', arguments: '{"a":1,"b":2}' };
      const end = { type: 'response.completed', response: { output: [{ ...item, ...fields }] } };
      expect(streamChatTools({ type: 'response.output_item.done', item: known }, end, end))
        .toEqual([{ id: 'ca', name: 'read', arguments: known.arguments }]);
      expect(streamChatTools({ type: 'response.function_call_arguments.delta', delta: known.arguments }, end, end))
        .toEqual([{ id: 'call_0', name: 'read', arguments: known.arguments }]);
    },
  );

  it('Responses 同帧首次出现的跨字段重名不能作为别名，重放后仍保留两项', () => {
    const a = { type: 'function_call', id: 'shared', arguments: { a: 1 } };
    const b = { type: 'custom_tool_call', id: 'ct_B', call_id: 'shared', input: 'b' };
    const end = { type: 'response.completed', response: { output: [a, b] } };
    expect(streamChatTools(end, end).map((tool) => tool.arguments)).toEqual(['{"a":1}', 'b']);
  });

  it('Responses 两个不同下标的参数即使使用不同种类的 ID 也要分别交付', () => {
    const item = { type: 'custom_tool_call', id: 'ct_A', name: 'read' };
    const type = 'response.custom_tool_call_input.delta';
    const next = { type, call_id: 'call_B', output_index: 1, delta: 'b' };
    const expected = [{ id: 'ct_A', name: 'read', arguments: 'a' }, { id: 'call_B', arguments: 'b' }];
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item },
      next,
      { type, item_id: 'ct_A', delta: 'a' },
    )).toEqual(expected);
    const pending = [
      { type: 'response.output_item.added', item },
      next,
      { type, output_index: 0, item_id: 'ct_A', delta: 'a' },
    ];
    const end = { type: 'response.completed', response: { output: [] } };
    expect(streamChatTools(...pending, end)).toEqual(expected);
    const second = { type: item.type, name: item.name, input: 'b!' };
    const completed = [expected[0], { id: 'call_B', name: 'read', arguments: 'b!' }];
    expect(streamChatTools(
      ...pending, { type: 'response.completed', response: { output: [{ ...second, call_id: 'call_B' }] } },
    )).toEqual(completed);
    expect(streamChatTools(
      ...pending, { type: 'response.output_item.done', output_index: 1, item: second }, end,
    )).toEqual(completed);
  });

  it('Responses 后续确认两种 ID 属于不同工具时，增量只交付给实际调用', () => {
    const first = { type: 'custom_tool_call', id: 'ct_A', name: 'read' };
    const second = { type: 'custom_tool_call', id: 'ct_B', call_id: 'call_B', name: 'write' };
    const type = 'response.custom_tool_call_input.delta';
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item: first },
      { type, call_id: 'call_B', delta: 'b' },
      { type, call_id: 'call_B', delta: '!' },
      { type: 'response.completed', response: { output: [{ ...first, call_id: 'call_A', input: 'a' }, second] } },
    )).toEqual([{ id: 'ct_A', name: 'read', arguments: 'a' }, { id: 'call_B', name: 'write', arguments: 'b!' }]);
    expect(streamChatTools(
      { type: 'response.output_item.added', item: { type: first.type, id: first.id } },
      { type, call_id: 'call_B', name: second.name, delta: 'b' },
      { type: 'response.completed', response: { output: [{ ...first, input: 'a' }] } },
    )).toEqual([{ id: 'ct_A', name: 'read', arguments: 'a' }, { id: 'call_B', name: 'write', arguments: 'b' }]);
  });

  it.each(['id', 'call_id'] as const)('Responses 多个工具只声明 %s 时，按后续配对归属交错的另一种 ID 增量', (field) => {
    const type = 'custom_tool_call';
    const items = ['A', 'B'].map((id) => ({ type, name: 'read', id, call_id: 'call_' + id }));
    const part = (item: typeof items[number], delta: string) => ({
      type: 'response.custom_tool_call_input.delta', delta,
      ...(field === 'id' ? { call_id: item.call_id } : { item_id: item.id }),
    });
    expect(streamChatTools(
      ...items.map((item, index) => ({
        type: 'response.output_item.added', output_index: index * 2 + 1, item: { type, name: item.name, [field]: item[field] },
      })),
      part(items[1], 'b'), part(items[0], 'a'), part(items[1], '!'), part(items[0], '?'),
      { type: 'response.output_item.done', item: items[1] },
      { type: 'response.completed', response: { output: items } },
    )).toEqual(items.map((item, i) => ({ id: item[field], name: 'read', arguments: i ? 'b!' : 'a?' })));
    expect(streamChatTools(
      ...items.map((item) => ({ type: 'response.output_item.added', item: { type, name: item.name, [field]: item[field] } })),
      { ...part(items[1], 'b'), output_index: 1 },
      { ...part(items[0], 'a'), output_index: 0 },
      { type: 'response.output_item.done', output_index: 1, item: items[1] },
      { type: 'response.completed', response: { output: items } },
    )).toEqual(items.map((item, i) => ({ id: item[field], name: 'read', arguments: i ? 'b' : 'a' })));
  });

  it.each([
    { type: 'function_call', declared: 'id', other: 'call_id', field: 'arguments', delta: '{', value: '{"a":1}' },
    { type: 'custom_tool_call', declared: 'call_id', other: 'id', field: 'input', delta: 'raw', value: 'raw!' },
  ] as const)('Responses $type 的单侧 ID 完成快照等待完整配对，不会创建第三次调用', ({
    type, declared, other, field, delta, value,
  }) => {
    const { context, send } = createChatToolStream();
    const output = ['A', 'B'].map((id) => ({ type, id, call_id: 'call_' + id }));
    for (const item of output) send({ type: 'response.output_item.added', item: { type, [declared]: item[declared] } });
    const part = type === 'function_call' ? 'response.function_call_arguments.delta' : 'response.custom_tool_call_input.delta';
    send({ type: part, output_index: 0, [other === 'id' ? 'item_id' : 'call_id']: output[0][other], delta });
    const late = type === 'function_call' ? { type, call_id: output[0].call_id, arguments: '{}' } : { type, input: '' };
    expect(send({ type: 'response.output_item.added', output_index: 0, item: late })).toBeUndefined();
    for (const [output_index, item] of output.entries()) {
      expect(send({ type: 'response.output_item.done', output_index, item: {
        type, ...(output_index || type === 'function_call' ? { [other]: item[other] } : {}), name: 'read', [field]: value,
      } })).toBeUndefined();
    }
    const end = { type: 'response.completed', response: { output } };
    send(end);
    expect(send(end)).toBeUndefined();
    expect(Object.values(context.toolCalls)).toEqual(output.map((item) => ({
      id: item[declared], name: 'read', arguments: value,
    })));
  });

  it.each(['added', 'done'])('Responses 仅凭同名不能把两次独立的 %s 合并为一个调用', (kind) => {
    const item = { type: 'function_call', name: 'read' };
    const type = 'response.output_item.' + kind;
    const a = kind === 'done' ? '{"a":1}' : '';
    const b = kind === 'done' ? '{"b":2}' : '';
    expect(streamChatTools(
      { type, item: { ...item, id: 'A', arguments: a } },
      { type, output_index: 1, item: { ...item, call_id: 'cb', arguments: b } },
      { type: 'response.completed', response: { output: [] } },
    )).toEqual([{ id: 'A', name: 'read', arguments: a }, { id: 'cb', name: 'read', arguments: b }]);
  });

  it('Responses 已完成的调用不接收其他工具的增量或压缩终帧', () => {
    const type = 'response.output_item.done';
    const item = { type: 'function_call', name: 'read' };
    const a = { ...item, id: 'A', arguments: '{"a":1}' };
    const b = { ...item, call_id: 'cb', arguments: '{"b":2}' };
    const expected = [a.arguments, b.arguments];
    expect(streamChatTools(
      { type, item: a },
      { type: 'response.function_call_arguments.delta', output_index: 1, call_id: 'cb', delta: b.arguments },
      { type, output_index: 1, item: b },
      { type: 'response.completed', response: { output: [] } },
    ).map((tool) => tool.arguments)).toEqual(expected);
    expect(streamChatTools(
      { type, output_index: 0, item: a },
      { type, item: b },
      { type: 'response.completed', response: { output: [b] } },
    ).map((tool) => tool.arguments)).toEqual(expected);
  });

  it.each([
    { type: 'function_call', target: 1, name: 'write', text: '{"b":2}' },
    { type: 'custom_tool_call', target: 0, name: 'read', text: 'raw!' },
  ])('Responses $type 只有位置的参数在 ID 确认后归入原调用', ({ type, target, name, text }) => {
    const { context, send } = createChatToolStream();
    const items = [{ type, id: 'A', name: 'read' }, { type, id: 'B', name }];
    for (const item of items) send({ type: 'response.output_item.added', item });
    const delta = type === 'function_call' ? 'response.function_call_arguments.delta' : 'response.custom_tool_call_input.delta';
    const call_id = 'call_' + target;
    expect(send({ type: delta, output_index: target, delta: text[0] })).toBeUndefined();
    expect(send({ type: delta, output_index: target, call_id, name, delta: text.slice(1) })).toBeUndefined();
    expect(send({ type: 'response.output_item.done', output_index: target, item: { ...items[target], call_id } }))
      .toEqual([{ index: target, argumentsDelta: text }]);
    send({ type: 'response.completed', response: { output: items } });
    expect(Object.values(context.toolCalls)).toEqual(items.map((item, index) => ({
      id: item.id, name: item.name, arguments: index === target ? text : '',
    })));
  });

  it('Responses 先确认位置再补齐调用 ID 时保留三段参数的实际顺序', () => {
    const item = { type: 'function_call', name: 'read' };
    const type = 'response.function_call_arguments.delta';
    expect(streamChatTools(
      { type: 'response.output_item.added', item: { ...item, id: 'A' } },
      { type: 'response.output_item.added', item: { ...item, id: 'B' } },
      { type, output_index: 1, delta: '{"b":' },
      { type, call_id: 'cb', delta: '2' },
      { type, output_index: 1, item_id: 'B', delta: '}' },
      { type: 'response.output_item.done', output_index: 1, item: { ...item, id: 'B', call_id: 'cb' } },
    ).map((tool) => tool.arguments)).toEqual(['', '{"b":2}']);
  });

  it('Responses 正文占用下标 0 时，后续下标仍可归入唯一的无下标声明', () => {
    const item = { type: 'custom_tool_call', name: 'read', id: 'A' };
    expect(streamChatTools(
      { type: 'response.output_text.delta', output_index: 0, delta: 'text' },
      { type: 'response.output_item.added', item },
      { type: 'response.custom_tool_call_input.delta', output_index: 1, delta: 'raw' },
      { type: 'response.output_item.done', output_index: 1, item: { ...item, call_id: 'ca' } },
    )).toEqual([{ id: 'A', name: 'read', arguments: 'raw' }]);
  });

  it('Responses 只有下标的参数不按同名或压缩终帧的位置猜测归属', () => {
    const item = { type: 'custom_tool_call', name: 'read' };
    const a = { ...item, id: 'A' };
    const b = { ...item, id: 'B' };
    const start = [
      { type: 'response.output_item.added', item: a },
      { type: 'response.output_item.added', item: b },
      { type: 'response.custom_tool_call_input.delta', output_index: 0, name: 'read', delta: 'new' },
    ];
    const end = { type: 'response.completed', response: { output: [{ ...b, input: 'b' }] } };
    expect(streamChatTools(...start, end).map((tool) => tool.arguments)).toEqual(['', 'b', 'new']);
    expect(streamChatTools(
      ...start, { type: 'response.output_item.done', output_index: 0, item: { ...item, id: 'C', call_id: 'cc' } }, end,
    )).toEqual([
      { id: 'A', name: 'read', arguments: '' }, { id: 'B', name: 'read', arguments: 'b' },
      { id: 'cc', name: 'read', arguments: 'new' },
    ]);
  });

  it('Responses 后补下标只会延后仍可能属于该位置的工具参数', () => {
    const { send } = createChatToolStream();
    const item = { type: 'custom_tool_call', name: 'read' };
    const type = 'response.custom_tool_call_input.delta';
    send({ type: 'response.output_item.added', output_index: 0, item: { ...item, id: 'A' } });
    send({ type: 'response.output_item.added', item: { ...item, id: 'B' } });
    expect(send({ type, output_index: 1, call_id: 'cb', delta: 'b' })).toBeUndefined();
    expect(send({ type, item_id: 'A', delta: 'a' })).toEqual([{ index: 0, argumentsDelta: 'a' }]);
    expect(send({ type: 'response.output_item.done', item: { ...item, id: 'B', call_id: 'cb' } }))
      .toEqual([{ index: 1, argumentsDelta: 'b' }]);
  });

  it.each([
    { known: { item_id: 'fc_A' }, paired: true },
    { known: { output_index: 0 }, paired: true },
    { known: { item_id: 'fc_A' }, paired: false },
  ])('Responses 两种 ID 交替续写时保留参数顺序 %j', ({ known, paired }) => {
    const item = { type: 'function_call', id: 'fc_A', name: 'read' };
    const type = 'response.function_call_arguments.delta';
    const call_id = 'call_A';
    const args = '{"n":0}';
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item },
      { type, call_id, delta: '{' },
      { type, ...known, delta: '"n":' },
      { type, call_id, delta: '0' },
      { type: 'response.function_call_arguments.done', ...known, arguments: args },
      { type: 'response.output_item.done', item: { ...item, ...(paired && { call_id }), arguments: args } },
      { type: 'response.completed', response: { output: [] } },
    )).toEqual([{ id: 'fc_A', name: 'read', arguments: args }]);
  });

  it.each([
    { type: 'function_call', field: 'arguments', declared: 'id', other: 'call_id', a: '{"a":1}', b: '{"b":2}' },
    { type: 'custom_tool_call', field: 'input', declared: 'call_id', other: 'item_id', a: 'raw A', b: 'raw B' },
  ])('Responses 未配对的同名 $type 不能合并冲突的完成参数', ({ type, field, declared, other, a, b }) => {
    const item = { type, name: 'read', [declared]: 'A' };
    const start = { type: 'response.output_item.added', output_index: 1, item };
    const args = type === 'function_call' ? 'response.function_call_arguments' : 'response.custom_tool_call_input';
    const part = { type: args + '.delta', name: 'read', [other]: 'cb', delta: b };
    const full = { ...item, [field]: a };
    const done = { type: 'response.output_item.done', output_index: 1, item: full };
    const finish = (...output: object[]) => ({ type: 'response.completed', response: { output } });
    const expected = [{ id: 'A', name: 'read', arguments: a }, { id: 'cb', name: 'read', arguments: b }];
    expect(streamChatTools(start, part, done, finish())).toEqual(expected);
    expect(streamChatTools(start, part, finish(full))).toEqual(expected);
    expect(streamChatTools(start, part, { type: args + '.done', output_index: 1, [field]: a }, finish())).toEqual(expected);
    const second = { type, name: 'read', [declared === 'id' ? 'call_id' : 'id']: 'cb', [field]: b };
    expect(streamChatTools(start, part, done, finish(full, second))).toEqual(expected);
    expect(streamChatTools(start, { ...part, delta: b[0] }, done, finish({ type: 'message' }, second))).toEqual(expected);
    expect(streamChatTools(start, { ...part, delta: ' \t' }, done, finish()).map((tool) => tool.arguments))
      .toEqual(type === 'function_call' ? [' \t' + a] : [a, ' \t']);
    const split = (value: string) => streamChatTools(
      start, { ...part, delta: value.slice(0, -1) }, done, { ...part, delta: value.slice(-1) }, finish(),
    );
    expect(split(b)).toEqual(expected);
    expect(split(a)).toEqual(expected.slice(0, 1));
    const partial = [start, { ...part, delta: a.slice(0, -3) }, done, { ...part, delta: a.slice(-3, -1) }];
    expect(streamChatTools(...partial, finish())).toEqual(expected.slice(0, 1));
    expect(streamChatTools(...partial, finish({ ...full, [declared === 'id' ? 'call_id' : 'id']: 'cb' })))
      .toEqual(expected.slice(0, 1));
    expect(streamChatTools(start, { ...part, delta: undefined, [field]: a.slice(0, -1) },
      { type: part.type, output_index: 1, delta: a.slice(-1) }, done, finish())).toEqual(expected.slice(0, 1));
  });

  it('Responses 两侧完整函数增量各自交付，交错的嵌套参数仍可合为一次调用', () => {
    const item = { type: 'function_call', name: 'read', id: 'A' };
    const start = { type: 'response.output_item.added', output_index: 0, item };
    const type = 'response.function_call_arguments.delta';
    const a = { type, item_id: 'A', delta: '{"a":1}' };
    const b = { type, call_id: 'cb', name: 'read', delta: '{"b":2}' };
    const end = { type: 'response.completed', response: { output: [] } };
    for (const parts of [[a, b], [b, a]]) {
      expect(streamChatTools(start, ...parts, end).map((tool) => tool.arguments)).toEqual([a.delta, b.delta]);
    }
    expect(streamChatTools(start, { ...a, delta: '{"data":[' }, b, { ...a, delta: ']}' }, end))
      .toEqual([{ id: 'A', name: 'read', arguments: '{"data":[{"b":2}]}' }]);
  });

  it('Responses 两份已完成的自定义输入即使共享前缀也分别交付', () => {
    const item = { type: 'custom_tool_call', name: 'read', id: 'A' };
    const other = { call_id: 'cb', name: 'read' };
    const a = { type: 'response.output_item.done', item: { ...item, input: 'raw A' } };
    const b = { type: 'response.custom_tool_call_input.done', ...other, input: 'raw' };
    for (const order of [[a, b], [b, a]]) {
      expect(streamChatTools(
        { type: 'response.output_item.added', item },
        { type: 'response.custom_tool_call_input.delta', ...other, delta: 'raw' },
        ...order, { type: 'response.completed', response: { output: [a.item] } },
      )).toEqual([{ id: 'A', name: 'read', arguments: 'raw A' }, { id: 'cb', name: 'read', arguments: 'raw' }]);
    }
  });

  it('Responses 只有完成快照能提前覆盖后续增量，中途快照后的相同字符仍须保留', () => {
    const item = { type: 'function_call', name: 'read', id: 'A' };
    const part = { type: 'response.function_call_arguments.delta', call_id: 'ca' };
    const run = (snapshot: object) => streamChatTools(
      { type: 'response.output_item.added', output_index: 1, item },
      { ...part, delta: '{"a":' }, snapshot, { ...part, delta: '1}' },
      { type: 'response.output_item.done', item: { ...item, call_id: 'ca' } },
    ).map((tool) => tool.arguments);
    expect(run({ ...part, arguments: '{"a":1' })).toEqual(['{"a":11}']);
    expect(run({ type: 'response.output_item.added', item: { type: item.type, call_id: 'ca', arguments: '{"a":1' } }))
      .toEqual(['{"a":11}']);
    expect(run({ type: 'response.output_item.done', item: { ...item, arguments: '{"a":1}' } })).toEqual(['{"a":1}']);
  });

  it.each([false, true])('Responses 条目快照先于 ID 配对时只交付一次参数，终帧补齐 ID %s', (paired) => {
    const item = { type: 'function_call', id: 'fc_A', name: 'read' };
    const call_id = 'call_A';
    const args = '{"x":1}';
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item },
      { type: 'response.function_call_arguments.delta', call_id, delta: args },
      { type: 'response.output_item.done', item: { ...item, arguments: args } },
      { type: 'response.completed', response: { output: paired ? [{ ...item, call_id, arguments: args }] : [] } },
    )).toEqual([{ id: 'fc_A', name: 'read', arguments: args }]);
  });

  it.each([['{}', 'raw'], ['raw{}', 'raw{}']])('Responses 未配对的增量在兼容字段 %s 前也要检查前缀', (fallback, expected) => {
    const item = { type: 'custom_tool_call', id: 'ct_A', name: 'write' };
    expect(streamChatTools(
      { type: 'response.output_item.added', item },
      { type: 'response.custom_tool_call_input.delta', call_id: 'call_A', delta: 'raw' },
      { type: 'response.completed', response: { output: [{ ...item, arguments: fallback }] } },
    )).toEqual([{ id: 'ct_A', name: 'write', arguments: expected }]);
  });

  it('Responses 暂存已定位的参数时，先交付工具身份并保留自定义类型', () => {
    const { context, send } = createChatToolStream();
    const item = { type: 'custom_tool_call', id: 'A', name: 'read' };
    const type = 'response.custom_tool_call_input.delta';
    send({ type: 'response.output_item.added', output_index: 0, item });
    expect(send({ type, call_id: 'ca', delta: 'a' })).toBeUndefined();
    const second = { type, output_index: 1, item_id: 'B', name: 'read' };
    expect(send({ ...second, delta: 'b' })).toEqual([{ index: 1, id: 'B', name: 'read' }]);
    expect(context.responsesCustomTools?.[1]).toBe('open');
    expect(send({ ...second, delta: '!' })).toBeUndefined();
    send({ type: 'response.output_item.done', item: { ...item, call_id: 'ca', input: 'a' } });
    expect(send({ type: 'response.completed', response: { output: [] } })).toEqual([{ index: 1, argumentsDelta: 'b!' }]);
    expect(context.toolCalls[1]).toEqual({ id: 'B', name: 'read', arguments: 'b!' });
  });

  it.each(['input', 'item'])('Responses 暂存 %s 完成快照时，Messages 等参数归位后才关闭自定义工具', (end) => {
    const stream = anthropicMessagesStream;
    const context = stream.createContext('test');
    const downstream = createClaudeDownstreamContext();
    const send = (frame: object) => stream.serializeEvent(stream.normalizeEvent(frame, context, 'test'), context, downstream);
    const item = { type: 'custom_tool_call', id: 'A', name: 'read' };
    send({ type: 'response.output_item.added', output_index: 0, item });
    send({ type: 'response.custom_tool_call_input.delta', call_id: 'ca', delta: 'raw' });
    expect(send(end === 'input'
      ? { type: 'response.custom_tool_call_input.done', output_index: 0, item_id: 'A', input: 'raw' }
      : { type: 'response.output_item.done', output_index: 0, item: { ...item, input: 'raw' } },
    )).toEqual([]);
    const lines = send({ type: 'response.output_item.done', item: { ...item, call_id: 'ca', input: 'raw' } });
    lines.push(...send({ type: 'response.completed', response: { output: [] } }));
    const inputs = pullSseEventsWithDone(lines.join('')).events.map(({ data }) => JSON.parse(data).delta?.partial_json).filter(Boolean);
    expect(inputs).toEqual([JSON.stringify({ value: 'raw' })]);
  });

  it('Responses 完整配对只认领一次两侧未归位的增量，其余已知工具继续即时输出', () => {
    const { context, send } = createChatToolStream();
    const item = { type: 'custom_tool_call', name: 'read' };
    const type = 'response.custom_tool_call_input.delta';
    send({ type: 'response.output_item.added', item: { ...item, id: 'A' } });
    send({ type: 'response.output_item.added', item: { ...item, call_id: 'call_B', name: 'write' } });
    send({ type, call_id: 'call_C', name: 'read', delta: '1' });
    send({ type, item_id: 'C', name: 'read', delta: '1' });
    expect(send({ type, call_id: 'call_B', delta: 'B' })).toEqual([{ index: 1, argumentsDelta: 'B' }]);
    const done = { ...item, id: 'C', call_id: 'call_C' };
    send({ type: 'response.output_item.done', output_index: 2, item: done });
    expect(Object.values(context.toolCalls).map((tool) => tool.arguments)).toEqual(['', 'B', '11']);
    expect(send({ type: 'response.completed', response: { output: [done] } })).toBeUndefined();
  });

  it.each(['completed', 'incomplete', 'failed'])('Responses %s 无完整配对时，保留唯一调用的参数增量', (status) => {
    const item = { type: 'function_call', id: 'fc_A', name: 'read' };
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item },
      { type: 'response.function_call_arguments.delta', call_id: 'call_A', delta: '{"page":1}' },
      { type: 'response.' + status, response: { output: [] } },
    )).toEqual([{ id: 'fc_A', name: 'read', arguments: '{"page":1}' }]);
  });

  it.each(['item', 'completed', 'empty'])('Responses 仅增量有工具名称时，%s 收尾仍交付名称', (end) => {
    const item = { type: 'function_call', id: 'fc_A' };
    const done = { ...item, call_id: 'call_A' };
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item },
      { type: 'response.function_call_arguments.delta', call_id: 'call_A', name: 'read', delta: '{"page":1}' },
      end === 'item'
        ? { type: 'response.output_item.done', item: done }
        : { type: 'response.completed', response: { output: end === 'empty' ? [] : [done] } },
    )).toEqual([{ id: 'fc_A', name: 'read', arguments: '{"page":1}' }]);
  });

  it.each([
    { type: 'function_call', name: 'write', arguments: '{"b":2}' },
    { type: 'custom_tool_call', name: 'read', input: '{"b":2}' },
  ])('Responses 压缩终帧的 $type $name 与原位置的名称或类型冲突时保留两次调用', (item) => {
    const first = { type: 'function_call', id: 'fc_A', name: 'read' };
    const second = { ...item, call_id: 'call_B' };
    const type = item.type === 'function_call' ? 'response.function_call_arguments.delta' : 'response.custom_tool_call_input.delta';
    const end = { type: 'response.completed', response: { output: [second] } };
    expect(streamChatTools(
      { type: 'response.output_item.done', output_index: 0, item: { ...first, arguments: '{"a":1}' } },
      end,
    ).map((tool) => tool.arguments)).toEqual(['{"a":1}', '{"b":2}']);
    expect(streamChatTools(
      { type: 'response.output_item.added', output_index: 0, item: first },
      { type, call_id: 'call_B', delta: '{"b":2}' },
      end,
    ).map((tool) => tool.arguments)).toEqual(['', '{"b":2}']);
  });

  it('Responses 暂存的参数归位后只为真正缺参数的函数补空对象', () => {
    const item = { type: 'function_call', name: 'read', arguments: '{}' };
    const type = 'response.function_call_arguments.delta';
    expect(streamChatTools(
      ...['fc_A', 'fc_B', 'fc_C'].map((id, output_index) => ({
        type: 'response.output_item.added', output_index, item: { ...item, id },
      })),
      { type, call_id: 'call_A', delta: '{"a":1}' },
      { type, item_id: 'fc_B', delta: '{"b":2}' },
      { type: 'response.output_item.done', item: { ...item, id: 'fc_A', call_id: 'call_A', arguments: '{"a":1}' } },
      { type: 'response.completed', response: { output: [] } },
    ).map((tool) => tool.arguments)).toEqual(['{"a":1}', '{"b":2}', '{}']);
    expect(streamChatTools(
      { type: 'response.output_item.added', item: { type: item.type, id: 'fc_A' } },
      { type, output_index: 0, call_id: 'call_A', delta: '' },
      { type: 'response.output_item.added', output_index: 0, item: { ...item, call_id: 'call_A' } },
      { type: 'response.completed', response: { output: [{ type: item.type, id: 'fc_A', call_id: 'call_A' }] } },
    )).toEqual([{ id: 'fc_A', name: 'read', arguments: '{}' }]);
  });

  it.each([1, 2])('Responses 终帧省略首个调用时，新工具不会覆盖已交付的 %i 个调用', (count) => {
    const { context, send } = createChatToolStream();
    const items = ['a', 'b', 'c'].slice(0, count + 1).map((input) => ({
      type: 'custom_tool_call', call_id: 'call_' + input, input,
    }));
    for (const [output_index, item] of items.slice(0, count).entries()) {
      send({ type: 'response.output_item.done', output_index, item });
    }
    const end = normalizeUpstreamStreamEvent({
      type: 'response.completed', response: { output: items.slice(1) },
    }, context, 'test');
    expect(end.toolCallDeltas).toEqual([{ index: count, id: items[count].call_id, argumentsDelta: items[count].input }]);
  });

  it('Responses 新下标的匿名增量不会并入无下标的已知调用', () => {
    const type = 'response.custom_tool_call_input.delta';
    expect(streamChatTools(
      { type, call_id: 'call_A', delta: 'a' },
      { type, output_index: 1, delta: 'b' },
      { type: 'response.output_item.done', output_index: 1, item: { type: 'custom_tool_call', call_id: 'call_B', input: 'b!' } },
    )).toEqual([
      { id: 'call_A', arguments: 'a' }, { id: 'call_B', arguments: 'b!' },
    ]);
  });

  it('Responses 终帧中只有首个工具能认领之前无下标的匿名增量', () => {
    const output = ['a', 'b', 'c'].map((input) => ({ type: 'custom_tool_call', call_id: 'call_' + input, input }));
    expect(streamChatTools(
      { type: 'response.custom_tool_call_input.delta', delta: 'a' },
      { type: 'response.completed', response: { output } },
    )).toEqual(output.map((item) => ({ id: item.call_id, arguments: item.input })));
    const end = { type: 'response.completed', response: { output: [
      { type: 'message', content: [{ type: 'output_text', text: 'head' }] },
      { type: 'custom_tool_call', name: 'read', input: 'ab' },
      output[1],
    ] } };
    expect(streamChatTools(
      { type: 'response.output_text.delta', output_index: 0, delta: 'head' },
      { type: 'response.custom_tool_call_input.delta', delta: 'a' },
      end, end,
    )).toEqual([{ id: 'call_1', name: 'read', arguments: 'ab' }, { id: 'call_b', arguments: 'b' }]);
  });

  it.each([false, true])('Responses 推断终帧归属时补齐前缀但不拼接不同的完整参数，前置正文 %s', (withText) => {
    const message = { type: 'message', content: [{ type: 'output_text', text: 'head' }] };
    const item = { type: 'function_call', name: 'read', arguments: '{"b":2}' };
    const prefix = withText ? [message] : [];
    const end = { type: 'response.completed', response: { output: [...prefix, item] } };
    const named = { ...end, response: { output: [...prefix, { ...item, id: 'B', call_id: 'cb' }] } };
    const expected = { id: `call_${prefix.length}`, name: item.name, arguments: item.arguments };
    for (const output_index of [undefined, prefix.length]) {
      const first = { type: 'response.function_call_arguments.delta', output_index, delta: '{"a":1}' };
      expect(streamChatTools(first, end, end)).toEqual([{ arguments: first.delta }, expected]);
      expect(streamChatTools({ ...first, call_id: 'ca' }, end, end)).toEqual([{ id: 'ca', arguments: first.delta }, expected]);
      expect(streamChatTools(first, named, named)).toEqual([{ arguments: first.delta }, { ...expected, id: 'cb' }]);
      const partial = { ...first, delta: '{"b":' };
      expect(streamChatTools(partial, end, end)).toEqual([expected]);
      expect(streamChatTools({ ...partial, call_id: 'cb' }, end, end)).toEqual([{ ...expected, id: 'cb' }]);
    }
  });

  it('Responses 前置正文后的匿名工具可凭等价函数参数归位，不能只凭占位、后缀或自定义 JSON 归位', () => {
    const args = '{"a":1,"b":2}';
    const check = (custom: boolean, value: string, delta = args) => streamChatTools(
      { type: custom ? 'response.custom_tool_call_input.delta' : 'response.function_call_arguments.delta', call_id: 'ca', delta },
      { type: 'response.completed', response: { output: [
        { type: 'message', content: [{ type: 'output_text', text: 'head' }] },
        { type: custom ? 'custom_tool_call' : 'function_call', name: 'read', [custom ? 'input' : 'arguments']: value },
      ] } },
    ).map((tool) => tool.arguments);
    const reordered = '{ "b": 2, "a": 1 }';
    expect(check(false, reordered)).toEqual([args]);
    expect(check(true, reordered)).toEqual([args, reordered]);
    expect(check(false, '{}', '{')).toEqual(['{}']);
    expect(check(false, '{}', '{}')).toEqual(['{}']);
    expect(check(false, '{ }', '{}')).toEqual(['{}']);
    for (const distinct of ['{}', ' ', '"b":2}']) expect(check(false, distinct)).toEqual([args, distinct]);
  });

  it('Responses 并行工具按已知 ID 补全缺下标的帧，不占用显式下标 0', () => {
    const { context, send } = createChatToolStream();
    for (const [output_index, id] of ['A', 'B'].entries()) {
      send({ type: 'response.output_item.added', output_index, item: {
        type: 'custom_tool_call', id, call_id: 'call_' + id, name: 'write',
      } });
    }
    const delta = 'response.custom_tool_call_input.delta';
    send({ type: delta, item_id: 'B', delta: '{}' });
    send({ type: delta, call_id: 'call_B', delta: '{}' });
    send({ type: 'response.output_item.done', item: { type: 'custom_tool_call', id: 'B', arguments: '{}{}!' } });
    send({ type: delta, output_index: 0, delta: 'first' });
    expect(context.toolCalls[0]).toEqual({ id: 'call_A', name: 'write', arguments: 'first' });
    expect(context.toolCalls[1]).toEqual({ id: 'call_B', name: 'write', arguments: '{}{}!' });
  });
});
