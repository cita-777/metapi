import { describe, expect, it } from 'vitest';
import { isRecord } from '../../../shared/values.js';
import { parseSseEvents, parseSsePayloads, protocolRecords } from '../../../test-fixtures/protocol/serialized.js';

import { createStreamTransformContext } from '../../shared/normalized.js';
import {
  completeResponsesStream,
  createOpenAiResponsesAggregateState,
  failResponsesStream,
  serializeConvertedResponsesEvents,
} from './aggregator.js';

function completedResponse(payloads: Record<string, unknown>[]) {
  const completed = payloads.filter(item => item.type === 'response.completed');
  expect(completed).toHaveLength(1);
  const { response } = completed[0];
  if (!isRecord(response)) throw new Error('缺少 response.completed 的响应正文');
  return response;
}

describe('serializeConvertedResponsesEvents', () => {
  function aggregateNative(frames: Array<{ type: string; [key: string]: unknown }>) {
    const state = createOpenAiResponsesAggregateState('test');
    const streamContext = createStreamTransformContext('test');
    return parseSsePayloads(frames.flatMap((frame) => serializeConvertedResponsesEvents({
      state, streamContext, usage: { promptTokens: 1, completionTokens: 2, totalTokens: 3 },
      event: { responsesEventType: frame.type, responsesPayload: frame },
    })));
  }

  it.each([
    { status: 'completed', deltas: ['{"skill":"read"}'] },
    { status: 'incomplete', deltas: ['{"skill":', '"read"}'] },
    { status: 'completed', deltas: [] },
    { status: 'completed', deltas: ['{', '}'] },
    { status: 'completed', deltas: ['{}', ' '] },
    { status: 'completed', deltas: ['{"skill":'], done: '{"skill":"read"}' },
  ])('原生函数调用保留两个 ID，声明时的空对象只在没有真实参数时生效 ($status, $deltas)', ({ status, deltas, done }) => {
    const item = { type: 'function_call', id: 'fc_one', call_id: 'call_one', name: 'Skill', arguments: '{}' };
    const position = { output_index: 0, item_id: item.id };
    const added = { type: 'response.output_item.added', sequence_number: 4, output_index: 0, item };
    const parts = deltas.map((delta, index) => ({
      type: 'response.function_call_arguments.delta', sequence_number: 5 + index, ...position, delta,
    }));
    const end = { type: 'response.function_call_arguments.done', ...position };
    const terminal = { type: 'response.' + status, sequence_number: 9 };
    const events = aggregateNative([
      added, ...parts, ...(done ? [{ ...end, sequence_number: 8, arguments: done }] : []),
      { ...terminal, response: { status, output: status === 'completed' ? [] : [item] } },
    ]);
    const args = done || deltas.join('') || '{}';
    const expected = { ...item, arguments: args };
    expect(events).toMatchObject([
      { ...added, item: { ...item, arguments: '' } },
      ...parts.map((part) => ({ ...part, call_id: item.call_id })),
      { ...end, ...(done && { sequence_number: 8 }), call_id: item.call_id, arguments: args },
      { type: 'response.output_item.done', output_index: 0, item: expected },
      { ...terminal, response: { status, output: [expected] } },
    ]);
  });

  it.each([
    { source: 'completed', declared: '{}', deltas: [' ', '\n'] },
    { source: 'incomplete', declared: {}, deltas: [' '] },
    { source: 'arguments.done', declared: '{}', deltas: [' '] },
    { source: 'output_item.done', declared: {}, deltas: [' '] },
    { source: 'completed', declared: {}, deltas: [' ', '{"a":1}'] },
  ])('原生 $source 在纯空白后仍能使用声明的空对象，真实参数优先 $deltas', ({ source, declared, deltas }) => {
    const item = { type: 'function_call', id: 'fc', call_id: 'call', name: 'read', arguments: declared };
    const pos = { output_index: 0, item_id: item.id };
    const status = source === 'incomplete' ? source : 'completed';
    const events = aggregateNative([
      { type: 'response.output_item.added', output_index: 0, item },
      ...deltas.map((delta) => ({ type: 'response.function_call_arguments.delta', ...pos, delta })),
      ...(source === 'arguments.done' ? [{ type: 'response.function_call_arguments.done', ...pos, arguments: ' ' }] : []),
      ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', output_index: 0, item: { ...item, arguments: '' } }] : []),
      { type: 'response.' + status, response: { status, output: [] } },
    ]);
    const args = deltas.join('').trim() ? deltas.join('') : '{}';
    expect(events[0]).toMatchObject({ item: { arguments: '' } });
    expect(events.slice(-3)).toMatchObject([
      { type: 'response.function_call_arguments.done', arguments: args },
      { type: 'response.output_item.done', item: { arguments: args } },
      { type: 'response.' + status, response: { output: [{ arguments: args }] } },
    ]);
  });

  it.each([
    { declared: '', status: 'completed' }, { declared: ' ', status: 'completed' },
    { declared: '{}', status: 'failed' }, { declared: {}, status: 'failed' },
  ])('原生函数调用不为未声明或失败的参数补空对象 $declared $status', ({ declared, status }) => {
    const item = { type: 'function_call', id: 'fc', call_id: 'call', name: 'read', arguments: declared };
    const events = aggregateNative([
      { type: 'response.output_item.added', output_index: 0, item },
      ...(typeof declared === 'object' ? [{ type: 'response.function_call_arguments.delta', output_index: 0, delta: ' ' }] : []),
      { type: 'response.' + status, response: { status, output: typeof declared === 'object' ? [item] : [] } },
    ]);
    expect(JSON.stringify(events)).not.toMatch(/"arguments":(?:"\{\}"|\{\})/);
    if (status === 'failed') expect(events.some((event) => event.type === 'response.function_call_arguments.done')).toBe(false);
  });

  it.each([
    { first: {}, later: { item_id: 'fc_real', call_id: 'call_real' } },
    { first: { call_id: 'call_real' }, later: { item_id: 'fc_real' } },
    { first: { item_id: 'fc_real' }, later: { call_id: 'call_real' } },
  ])('原生函数参数从 $first 补齐 $later 时沿用已声明的输出项', ({ first, later }) => {
    const delta = 'response.function_call_arguments.delta';
    const events = aggregateNative([
      { type: delta, output_index: 0, ...first, delta: '{"q":' },
      { type: delta, output_index: 0, ...later, delta: '"x"}' },
      { type: 'response.function_call_arguments.done', item_id: 'fc_real' },
      { type: 'response.completed', response: { output: [{ type: 'function_call', id: 'fc_real', call_id: 'call_real' }] } },
    ]);
    const id = (events[0].item as { id: string }).id;
    const position = { output_index: 0, item_id: id, call_id: 'call_real' };
    const item = { type: 'function_call', id, call_id: 'call_real', arguments: '{"q":"x"}' };
    expect(events).toMatchObject([
      { type: 'response.output_item.added', output_index: 0, item: { id: expect.any(String) } },
      { type: delta, output_index: 0, item_id: id, delta: '{"q":' },
      { type: delta, ...position, delta: '"x"}' },
      { type: 'response.function_call_arguments.done', ...position, arguments: item.arguments },
      { type: 'response.output_item.done', output_index: 0, item },
      { type: 'response.completed', response: { output: [item] } },
    ]);
  });

  it.each([
    { type: 'custom_tool_call', update: 'custom_tool_call_input.delta', expected: { input: 'AB' } },
    { type: 'reasoning', update: 'reasoning_summary_text.delta', expected: { summary: [{ text: 'AB' }] } },
    { type: 'image_generation_call', update: 'image_generation_call.partial_image',
      expected: { partial_images: [{ partial_image_b64: 'A' }, { partial_image_b64: 'B' }] } },
  ])('稀疏 $type 迟到的 item_id 能单独定位已声明的输出项', ({ type, update, expected }) => {
    const event = 'response.' + update;
    const part = (text: string) => type === 'image_generation_call' ? { partial_image_b64: text } : { delta: text };
    const events = aggregateNative([
      { type: event, output_index: 0, ...part('A') },
      { type: event, output_index: 0, item_id: 'late', ...part('B') },
      { type: 'response.output_item.done', item_id: 'late', item: { type, id: 'late' } },
      { type: 'response.completed', response: { output: [] } },
    ]);
    const id = (events[0].item as { id: string }).id;
    const item = { type, id, ...expected };
    expect(events.filter((e) => e.type === 'response.output_item.added')).toHaveLength(1);
    expect(events.filter((e) => e.type === event).map((e) => e.item_id)).toEqual([id, id]);
    expect(events.slice(-2)).toMatchObject([
      { type: 'response.output_item.done', output_index: 0, item_id: id, item },
      { type: 'response.completed', response: { output: [item] } },
    ]);
  });

  it.each(['item_id', 'call_id'])('同一下标的两个显式 %s 不同，参数分别归入原调用', (field) => {
    const type = 'response.function_call_arguments.delta';
    const first = field === 'item_id' ? 'fc_0' : 'call_0';
    const events = aggregateNative([
      { type, output_index: 0, [field]: first, delta: '{"a":' },
      { type, output_index: 0, [field]: 'second', delta: '{"b":' },
      { type, [field]: first, delta: '1}' },
      { type, output_index: 0, delta: '2}' },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.filter((e) => e.type === type).map((e) => e.output_index)).toEqual([0, 1, 0, 1]);
    expect(events.at(-1)).toMatchObject({ response: { output: [{ arguments: '{"a":1}' }, { arguments: '{"b":2}' }] } });
  });

  it('显式 item_id 与另一槽已发出的 ID 重名时，后续增量按上游别名归属', () => {
    const type = 'response.function_call_arguments.delta';
    const events = aggregateNative([
      { type, output_index: 0, delta: '{"a":' },
      { type, output_index: 1, item_id: 'fc_0', call_id: 'second', delta: '{"b":' },
      { type, item_id: 'fc_0', delta: '2}' },
      { type, output_index: 0, call_id: 'first', delta: '1}' },
      { type: 'response.completed', response: { output: [] } },
    ]);
    const parts = events.filter((e) => e.type === type);
    const second = parts[1].item_id;
    expect(second).toEqual(expect.stringMatching(/\S/));
    expect(second).not.toBe('fc_0');
    expect(parts.map((e) => [e.output_index, e.item_id])).toEqual([[0, 'fc_0'], [1, second], [1, second], [0, 'fc_0']]);
    const items = [
      { id: 'fc_0', call_id: 'first', arguments: '{"a":1}' },
      { id: second, call_id: 'second', arguments: '{"b":2}' },
    ];
    expect(events.filter((e) => e.type === 'response.output_item.done').map((e) => e.item)).toMatchObject(items);
    expect(events.at(-1)).toMatchObject({ response: { output: items } });
  });

  it('消息与工具生成的 ID 撞号后，仍按上游原始 ID 配对稀疏正文', () => {
    const type = 'response.output_text.delta';
    const events = aggregateNative([
      { type: 'response.function_call_arguments.delta', output_index: 0, delta: '{}' },
      { type, item_id: 'fc_0', delta: 'A' },
      { type, output_index: 1, delta: 'B' },
      { type: 'response.output_text.done', item_id: 'fc_0', output_index: 1, text: 'AB' },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.filter((e) => e.type === type)).toMatchObject([
      { output_index: 1, item_id: 'fc_0_1', delta: 'A' }, { output_index: 1, item_id: 'fc_0_1', delta: 'B' },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'AB', output: [
      { type: 'function_call', id: 'fc_0', arguments: '{}' },
      { type: 'message', id: 'fc_0_1', content: [{ text: 'AB' }] },
    ] } });
  });

  it('其他项生成的 call_id 不会截走上游同名调用的参数', () => {
    const type = 'response.function_call_arguments.delta';
    const events = aggregateNative([
      { type, output_index: 0, delta: '{"a":' },
      { type, output_index: 1, item_id: 'fc_other', call_id: 'call_0', delta: '{"b":2}' },
      { type, output_index: 0, call_id: 'call_real', delta: '1}' },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output: [
      { id: 'fc_0', call_id: 'call_real', arguments: '{"a":1}' },
      { id: 'fc_other', call_id: 'call_0', arguments: '{"b":2}' },
    ] } });
  });

  it('原生自定义工具的空对象是原文，只有 item_id 的增量仍保留 call_id', () => {
    const item = { type: 'custom_tool_call', id: 'ct_one', call_id: 'call_one', name: 'patch', input: '{}' };
    const events = aggregateNative([
      { type: 'response.output_item.added', output_index: 0, item },
      { type: 'response.custom_tool_call_input.delta', item_id: item.id, output_index: 0, delta: ' tail' },
      { type: 'response.completed', response: { status: 'completed', output: [] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output: [{ ...item, input: '{} tail' }] } });
  });

  it.each([
    { status: 'completed', done: {}, input: '{} tail' },
    { status: 'incomplete', done: { input: '' }, input: '{} tail' },
    { status: 'failed', done: { input: '{}' }, input: '{}' },
    { status: 'completed', done: { input: ' ' }, input: ' ' },
  ])('原生自定义工具保留输入增量，显式原文优先于已有片段 ($status, $done)', ({ status, done, input }) => {
    const item = { type: 'custom_tool_call', id: 'ct_one', call_id: 'call_one', name: 'patch', input: '' };
    const events = aggregateNative([
      { type: 'response.output_item.added', output_index: 0, item },
      ...['{}', ' tail'].map(delta => ({ type: 'response.custom_tool_call_input.delta', item_id: item.id, delta })),
      { type: 'response.custom_tool_call_input.done', item_id: item.id, sequence_number: 5, ...done },
      { type: 'response.output_item.done', output_index: 0, item },
      { type: 'response.' + status, response: { status, output: [item] } },
    ]);
    expect(events.slice(3)).toMatchObject([
      { type: 'response.custom_tool_call_input.done', sequence_number: 5, call_id: item.call_id, input },
      { type: 'response.output_item.done', item: { ...item, input } },
      { type: 'response.' + status, response: { status, output: [{ ...item, input }] } },
    ]);
  });

  it('推理摘要的完成帧省略文本或只列出部分段落时，保留各段已收到的内容', () => {
    const item = { type: 'reasoning', id: 'rs_one', summary: [{ type: 'summary_text', text: '' }] };
    const pos = { item_id: item.id, output_index: 0 };
    const events = aggregateNative([
      { type: 'response.reasoning_summary_text.delta', ...pos, summary_index: 0, delta: '第一段' },
      { type: 'response.reasoning_summary_text.done', ...pos, summary_index: 0 },
      { type: 'response.reasoning_summary_part.done', ...pos, summary_index: 0, part: item.summary[0] },
      { type: 'response.reasoning_summary_text.delta', ...pos, summary_index: 1, delta: '第二' },
      { type: 'response.reasoning_summary_text.done', ...pos, summary_index: 1, text: '第二段' },
      { type: 'response.output_item.done', output_index: 0, item },
      { type: 'response.completed', response: { output: [item] } },
    ]);
    const summary = [{ type: 'summary_text', text: '第一段' }, { type: 'summary_text', text: '第二段' }];
    expect(events.filter(event => event.type === 'response.reasoning_summary_text.done'))
      .toMatchObject([{ text: '第一段' }, { text: '第二段' }]);
    expect(events.filter(event => event.type === 'response.reasoning_summary_part.done'))
      .toMatchObject([{ part: summary[0] }, { part: summary[1] }]);
    expect(events.at(-2)).toMatchObject({ type: 'response.output_item.done', item: { summary } });
    expect(completedResponse(events)).toMatchObject({ output: [{ ...item, summary }] });
    expect(item.summary).toEqual([{ type: 'summary_text', text: '' }]);
  });

  it.each(['arguments.done', 'output_item.done', 'completed'])('原生 %s 的合法空对象替换仅含空白的参数', (source) => {
    const item = { type: 'function_call', id: 'fc_one', call_id: 'call_one', name: 'read', arguments: '{}' };
    const pos = { output_index: 0, item_id: item.id };
    const events = aggregateNative([
      { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: ' ' } },
      ...(source === 'arguments.done'
        ? [{ type: 'response.function_call_arguments.done', ...pos, arguments: '{}' }]
        : [{ type: 'response.function_call_arguments.delta', ...pos, delta: ' \n' }]),
      ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', output_index: 0, item }] : []),
      { type: 'response.completed', response: { status: 'completed', output: source === 'completed' ? [item] : [] } },
    ]);
    expect(events.find((event) => event.type === 'response.function_call_arguments.done')?.arguments).toBe('{}');
    expect(events.at(-1)).toMatchObject({ response: { output: [item] } });
  });

  it.each([
    { withPart: false, withOutput: true },
    { withPart: false, withOutput: false },
    { withPart: true, withOutput: false },
    { withPart: true, withOutput: true },
  ])('原生文本先给下标再给 ID 时只打开一个消息项，声明内容块=$withPart，终帧有输出=$withOutput', ({ withPart, withOutput }) => {
    const item = { type: 'message', id: 'late', content: [{ type: 'output_text', text: 'Hello World!' }] };
    const events = aggregateNative([
      ...(withPart ? [{ type: 'response.content_part.added', output_index: 0, part: { type: 'output_text', text: '' } }] : []),
      { type: 'response.output_text.delta', output_index: 0, delta: 'Hello' },
      { type: 'response.output_text.delta', item_id: item.id, delta: ' World' },
      { type: 'response.output_text.done', item_id: item.id, text: 'Hello World!' },
      { type: 'response.completed', response: { status: 'completed', output: withOutput ? [item] : [] } },
    ]);
    const added = events.filter((event) => event.type === 'response.output_item.added');
    expect(added).toHaveLength(1);
    const id = (added[0].item as { id: string }).id;
    for (const event of events.filter((entry) => entry.item_id)) {
      expect(event).toMatchObject({ item_id: id, output_index: 0 });
    }
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'Hello World!', output: [{ ...item, id }] } });
  });

  it.each(['空终帧', '只含第二项', '无完成快照'])('原生下标与未知 ID 各自属于独立消息时保留两条正文 (%s)', (mode) => {
    const b = { type: 'message', id: 'b', content: [{ type: 'output_text', text: 'B' }] };
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'B' },
      ...(mode === '无完成快照' ? [] : [{ type: 'response.output_text.done', item_id: 'b', text: 'B' }]),
      { type: 'response.completed', response: { output: mode === '只含第二项' ? [b] : [] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'AB', output: [
      { id: 'msg_0', content: [{ text: 'A' }] }, b,
    ] } });
    expect(events.filter((e) => e.type === 'response.output_text.delta')).toMatchObject([
      { output_index: 0, item_id: 'msg_0', delta: 'A' }, { output_index: 1, item_id: 'b', delta: 'B' },
    ]);
  });

  it('空终帧按到达顺序排空连续待确认的消息', () => {
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'B' },
      { type: 'response.output_text.delta', item_id: 'c', delta: 'C' },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'ABC', output: [
      { id: 'msg_0', content: [{ text: 'A' }] },
      { id: 'b', content: [{ text: 'B' }] },
      { id: 'c', content: [{ text: 'C' }] },
    ] } });
    expect(events.filter((e) => e.type === 'response.output_text.delta').map((e) => e.delta)).toEqual(['A', 'B', 'C']);
  });

  it.each(['AB', 'B'])('工具和进度事件不越过待确认的正文，完成快照为 %s', (text) => {
    const tool = { type: 'function_call', id: 'tool', name: 'read', call_id: 'call', arguments: '{}' };
    const messages = text === 'AB'
      ? [{ id: 'msg_0', content: [{ text }] }]
      : [{ id: 'msg_0', content: [{ text: 'A' }] }, { id: 'b', content: [{ text }] }];
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A', sequence_number: 1 },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'B', sequence_number: 2 },
      { type: 'response.in_progress', sequence_number: 3 },
      { type: 'response.output_item.added', output_index: 1, item: tool, sequence_number: 4 },
      { type: 'response.output_text.done', item_id: 'b', text, sequence_number: 5 },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.map((e) => e.sequence_number).filter(Boolean)).toEqual([1, 2, 3, 4, 5]);
    expect(events.find((e) => e.sequence_number === 4)).toMatchObject({ output_index: messages.length, item: { id: tool.id } });
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'AB', output: [...messages, { id: tool.id }] } });
  });

  it.each([
    ['function_call', 'fc', 'arguments'],
    ['custom_tool_call', 'ct', 'input'],
  ])('稀疏正文挤占下标后，两个 %s 的声明、增量和快照仍各自归位', (type, prefix, field) => {
    const first = { type, id: prefix + '_1', call_id: 'call_1', name: 'first', [field]: '' };
    const second = { type, id: prefix + '_2', call_id: 'call_2', name: 'second', [field]: '' };
    const delta = 'response.' + type + '_' + field + '.delta';
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'B' },
      { type: 'response.output_item.added', output_index: 1, item: first },
      { type: 'response.output_item.added', output_index: 2, item: second },
      { type: 'response.output_text.done', item_id: 'b', text: 'B' },
      { type: delta, item_id: first.id, delta: '{"a":' },
      { type: delta, item_id: second.id, delta: '{"b":' },
      { type: delta, call_id: second.call_id, delta: '2' },
      { type: delta, call_id: first.call_id, delta: '1' },
      { type: delta, output_index: 1, delta: '}' },
      { type: delta, output_index: 2, delta: '}' },
      { type: 'response.output_item.done', item: { type, call_id: first.call_id } },
      { type: 'response.completed', response: { output: [{ type, call_id: second.call_id }] } },
    ]);
    const one = { output_index: 2, item_id: first.id, call_id: first.call_id };
    const two = { output_index: 3, item_id: second.id, call_id: second.call_id };
    expect(events.filter((e) => e.type === 'response.output_item.added')).toMatchObject([
      { output_index: 0, item: { id: 'msg_0' } }, { output_index: 1, item: { id: 'b' } },
      { output_index: 2, item: first }, { output_index: 3, item: second },
    ]);
    expect(events.filter((e) => e.type === delta)).toMatchObject([one, two, two, one, one, two]);
    expect(events.find((e) => e.type === 'response.output_item.done')).toMatchObject({
      output_index: 2, item: { ...first, [field]: '{"a":1}' },
    });
    expect(events.at(-1)).toMatchObject({ response: { output: [
      { id: 'msg_0', content: [{ text: 'A' }] }, { id: 'b', content: [{ text: 'B' }] },
      { ...first, [field]: '{"a":1}' }, { ...second, [field]: '{"b":2}' },
    ] } });
  });

  it('重排后第二个函数的无 ID 首片不能发给占用该下标的第一个函数', () => {
    const type = 'response.function_call_arguments.delta';
    const first = { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'first' };
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'B' },
      { type: 'response.output_item.added', output_index: 1, item: first },
      { type, output_index: 2, delta: '{"x":' },
      { type: 'response.output_text.done', item_id: 'b', text: 'B' },
      { type, output_index: 2, item_id: 'fc_2', call_id: 'call_2', delta: '"1"}' },
      { type, output_index: 1, delta: '{"a":1}' },
      { type: 'response.completed', response: { output: [{ type: 'function_call', id: 'fc_2' }] } },
    ]);
    expect(events.filter((e) => e.type === type)).toMatchObject([
      { output_index: 3, item_id: 'fc_3', call_id: 'call_3', delta: '{"x":' },
      { output_index: 3, item_id: 'fc_3', call_id: 'call_2', delta: '"1"}' },
      { output_index: 2, item_id: first.id, call_id: first.call_id, delta: '{"a":1}' },
    ]);
    expect(events.filter((e) => e.type === 'response.function_call_arguments.done')).toMatchObject([
      { output_index: 2, item_id: first.id, call_id: first.call_id, arguments: '{"a":1}' },
      { output_index: 3, item_id: 'fc_3', call_id: 'call_2', arguments: '{"x":"1"}' },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output: [
      { id: 'msg_0' }, { id: 'b' }, { ...first, arguments: '{"a":1}' },
      { type: 'function_call', id: 'fc_3', call_id: 'call_2', arguments: '{"x":"1"}' },
    ] } });
  });

  it.each([false, true])('终帧补全重排后的匿名函数，仅显式下标经过上游映射，显式下标=%s', (indexed) => {
    const type = 'response.function_call_arguments.delta';
    const first = { type: 'function_call', arguments: '{"a":1}' };
    const second = { type: 'function_call', arguments: '{"b":2}' };
    const events = aggregateNative([
      { type: 'response.output_text.delta', item_id: 'msg', delta: 'A' },
      { type, output_index: 0, delta: '{"a":' },
      { type, output_index: 1, delta: '{"b":' },
      { type: 'response.completed', response: { output: indexed
        ? [{ ...second, output_index: 1 }, { ...first, output_index: 0 }]
        : [{ type: 'message', id: 'msg' }, first, second] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output: [
      { id: 'msg' }, { id: 'fc_1', arguments: '{"a":1}' }, { id: 'fc_2', arguments: '{"b":2}' },
    ] } });
  });

  it.each(['reasoning', 'image_generation_call'])('重排后的两个 %s 按原下标接收后续事件', (type) => {
    const reasoning = type === 'reasoning';
    const update = reasoning ? 'response.reasoning_summary_text.delta' : 'response.image_generation_call.completed';
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_item.added', output_index: 0, item: { type, id: 'first' } },
      { type: 'response.output_item.added', output_index: 1, item: { type, id: 'second' } },
      { type: update, output_index: 1, ...(reasoning ? { delta: 'B' } : { result: 'B' }) },
      { type: update, output_index: 0, ...(reasoning ? { delta: 'A' } : { result: 'A' }) },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.filter((e) => e.type === update)).toMatchObject([
      { output_index: 2, item_id: 'second' }, { output_index: 1, item_id: 'first' },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output: [
      { id: 'msg_0' },
      { id: 'first', ...(reasoning ? { summary: [{ text: 'A' }] } : { result: 'A' }) },
      { id: 'second', ...(reasoning ? { summary: [{ text: 'B' }] } : { result: 'B' }) },
    ] } });
  });

  it.each([
    { initial: { call_id: 'call' }, later: { item_id: 'fc' } },
    { initial: { id: 'fc' }, later: { call_id: 'call' } },
  ])('工具增量补齐 $later 后可以单独用它定位同一项', ({ initial, later }) => {
    const type = 'response.function_call_arguments.delta';
    const events = aggregateNative([
      { type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', ...initial } },
      { type, item_id: 'fc', call_id: 'call', delta: '{' },
      { type, ...later, delta: '}' },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output: [
      { type: 'function_call', id: 'fc', call_id: 'call', arguments: '{}' },
    ] } });
  });

  it('确认同一消息时只比较它自己的增量，交错的另一条消息保持原位', () => {
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'B' },
      { type: 'response.output_text.delta', item_id: 'c', delta: 'C' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'D' },
      { type: 'response.output_item.done', item_id: 'b', item: {
        type: 'message', content: [{ type: 'output_text', text: 'ABD' }],
      } },
      { type: 'response.completed', response: { output: [] } },
    ]);
    expect(events.filter((e) => e.type === 'response.output_text.delta').map((e) => e.delta)).toEqual(['A', 'B', 'C', 'D']);
    expect(events.at(-1)).toMatchObject({ response: { output: [
      { id: 'msg_0', content: [{ text: 'ABD' }] }, { id: 'c', content: [{ text: 'C' }] },
    ] } });
  });

  it.each([
    { source: 'output_text.done', idFirst: false, withDelta: false },
    { source: 'output_item.done', idFirst: false, withDelta: true },
    { source: 'output_item.done', idFirst: false, withDelta: false },
    { source: 'completed', idFirst: false, withDelta: false },
    { source: 'completed', idFirst: false, withDelta: true },
    { source: 'completed', idFirst: true, withDelta: true },
    { source: 'output_text.done', idFirst: true, withDelta: true },
    { source: '仅下标完成', idFirst: true, withDelta: true },
    { source: '仅下标完成', idFirst: false, withDelta: true },
    { source: '双标识增量', idFirst: true, withDelta: true },
    { source: '双标识增量', idFirst: false, withDelta: true },
  ])('原生 $source 确认同一消息时沿用首个 ID (ID 先到=$idFirst, 分开增量=$withDelta)', ({ source, idFirst, withDelta }) => {
    const item = { type: 'message', id: 'late', content: [{ type: 'output_text', text: 'Hello!' }] };
    const byId = { item_id: item.id };
    const byIndex = { output_index: 0 };
    const delta = 'response.output_text.delta';
    const events = aggregateNative([
      { type: delta, ...(idFirst ? byId : byIndex), delta: withDelta ? 'He' : 'Hello' },
      ...(withDelta ? [
        { type: delta, ...(idFirst ? byIndex : byId), delta: 'll' },
        { type: delta, ...(idFirst ? byId : byIndex), delta: 'o' },
      ] : []),
      ...(source === '双标识增量' ? [{ type: delta, ...byIndex, ...byId, delta: '!' }] : []),
      ...(source === 'output_text.done' ? [{ type: 'response.output_text.done', ...byId, text: 'Hello!' }] : []),
      ...(source === '仅下标完成' ? [{ type: 'response.output_text.done', ...byIndex, text: 'Hello!' }] : []),
      ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', item }] : []),
      { type: 'response.completed', response: { output: source === 'completed' ? [item] : [] } },
    ]);
    const id = idFirst ? item.id : 'msg_0';
    expect(events.filter((e) => e.type === 'response.output_item.added')).toMatchObject([{ item: { id } }]);
    expect(events.filter((e) => e.type === 'response.output_item.done')).toMatchObject([{ item: { id } }]);
    for (const event of events.filter((e) => e.item_id)) expect(event).toMatchObject({ output_index: 0, item_id: id });
    expect(events.filter((e) => e.type === delta).map((e) => e.delta).join('')).toBe(source === '双标识增量' ? 'Hello!' : 'Hello');
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'Hello!', output: [{ ...item, id }] } });
  });

  it('原生消息先有 ID、后有显式下标，内容块和交错帧不会让它重开或重复', () => {
    const item = { type: 'message', id: 'early', content: [{ type: 'output_text', text: 'AB!' }] };
    const events = aggregateNative([
      { type: 'response.output_text.delta', item_id: item.id, delta: 'A' },
      { type: 'response.content_part.added', output_index: 2, part: { type: 'output_text', text: '' } },
      { type: 'response.output_text.delta', output_index: 2, delta: 'B' },
      { type: 'response.in_progress', response: { status: 'in_progress' } },
      { type: 'response.output_text.done', output_index: 2, item_id: item.id, text: 'AB!' },
      { type: 'response.output_item.done', output_index: 2, item },
      { type: 'response.completed', response: { output: [item] } },
    ]);
    expect(events.filter((e) => e.type === 'response.output_item.added')).toMatchObject([{ item: { id: item.id } }]);
    expect(events.filter((e) => e.type === 'response.content_part.added')).toHaveLength(1);
    expect(events.filter((e) => e.type === 'response.output_item.done')).toMatchObject([{ output_index: 0, item }]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'AB!', output: [item] } });
  });

  it('仅带下标的正文已结束时，终帧的迟到 ID 只作为别名', () => {
    const item = { type: 'message', id: 'late', content: [{ type: 'output_text', text: 'A' }] };
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.done', output_index: 0, text: 'A' },
      { type: 'response.completed', response: { output: [item] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output: [{ ...item, id: 'msg_0' }] } });
  });

  it.each(['output_text.done', 'content_part.done'])('原生 %s 关闭匹配后，迟到的 ID 不能改名或占用别的槽位', (source) => {
    const part = { type: 'output_text', text: 'first' };
    const item = { type: 'message', id: 'msg_late', content: [part] };
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: part.text },
      { type: 'response.' + source, output_index: 0, ...(source === 'output_text.done' ? { text: part.text } : { part }) },
      { type: 'response.output_text.delta', item_id: 'second', delta: 'second' },
      { type: 'response.output_item.done', output_index: 0, item },
      { type: 'response.completed', response: { output: [item] } },
    ]);
    const expected = { ...item, id: 'msg_0' };
    expect(events.filter((e) => e.type === 'response.output_item.done')).toMatchObject([
      { output_index: 0, item: expected }, { output_index: 1, item: { id: 'second' } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'firstsecond', output: [expected, { id: 'second' }] } });
  });

  it('原生文本有多个未绑定 ID 的消息时，不把新的消息并入其中一个', () => {
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', output_index: 1, delta: 'B' },
      { type: 'response.output_text.delta', item_id: 'third', delta: 'C' },
      { type: 'response.output_text.done', item_id: 'third', text: 'C!' },
      { type: 'response.completed', response: { status: 'completed', output: [] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'ABC!', output: [
      { content: [{ text: 'A' }] }, { content: [{ text: 'B' }] }, { id: 'third', content: [{ text: 'C!' }] },
    ] } });
  });

  it('终帧按位置补全两条未绑定 ID 的消息，沿用已声明的 ID', () => {
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', output_index: 1, delta: 'B' },
      { type: 'response.completed', response: { output: [
        { type: 'message', id: 'a', content: [{ type: 'output_text', text: 'A!' }] },
        { type: 'message', id: 'b', content: [{ type: 'output_text', text: 'B!' }] },
      ] } },
    ]);
    const output = [
      { id: 'msg_0', content: [{ text: 'A!' }] },
      { id: 'msg_1', content: [{ text: 'B!' }] },
    ];
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'A!B!', output } });
    expect(events.filter((e) => e.type === 'response.output_item.done')).toMatchObject([
      { output_index: 0, item: output[0] }, { output_index: 1, item: output[1] },
    ]);
  });

  it.each([
    { delta: 'A', text: '' },
    { delta: '', text: 'A' },
  ])('未绑定 ID 的增量或终帧快照为空时保留同一条正文 ($delta, $text)', ({ delta, text }) => {
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta },
      { type: 'response.completed', response: { output: [
        { type: 'message', id: 'a', content: [{ type: 'output_text', text }] },
      ] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'A', output: [
      { id: 'msg_0', content: [{ text: 'A' }] },
    ] } });
  });

  it('终帧中不同 ID 的消息不能继承已有消息的其他段落', () => {
    const item = { type: 'message', id: 'msg_b', content: [{ type: 'output_text', text: 'B0' }] };
    const events = aggregateNative([
      ...['A0', 'A1'].map((delta, content_index) => ({
        type: 'response.output_text.delta', output_index: 0, item_id: 'msg_a', content_index, delta,
      })),
      { type: 'response.completed', response: { output: [item] } },
    ]);
    expect(completedResponse(events)).toMatchObject({ output: [
      { id: 'msg_a', content: [{ text: 'A0' }, { text: 'A1' }] }, item,
    ] });
  });

  it('稀疏终帧只包含不同正文的新消息时，不覆盖同位置未绑定 ID 的消息', () => {
    const item = { type: 'message', id: 'b', content: [{ type: 'output_text', text: 'B' }] };
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.completed', response: { output: [item] } },
    ]);
    expect(events.at(-1)).toMatchObject({ response: { output_text: 'AB', output: [
      { id: 'msg_0', content: [{ text: 'A' }] }, item,
    ] } });
  });

  it.each(['incomplete', 'failed'])('原生 %s 终帧用快照合并暂存的同一条正文', (status) => {
    const item = { type: 'message', id: 'late', content: [{ type: 'output_text', text: 'Hello World' }] };
    const events = aggregateNative([
      { type: 'response.output_text.delta', output_index: 0, delta: 'Hello' },
      { type: 'response.output_text.delta', item_id: item.id, delta: ' World' },
      { type: 'response.' + status, response: { status, output: [item] } },
    ]);
    expect(events.at(-1)).toMatchObject({
      type: 'response.' + status, response: { status, output_text: 'Hello World', output: [{ ...item, id: 'msg_0' }] },
    });
    expect(events.filter((e) => e.type === 'response.output_item.added')).toHaveLength(1);
    expect(events.filter((e) => e.type === 'response.output_text.delta')).toMatchObject([
      { output_index: 0, item_id: 'msg_0', delta: 'Hello' }, { output_index: 0, item_id: 'msg_0', delta: ' World' },
    ]);
  });

  it.each(['response.failed', 'error', 'response'])('失败入口在交付暂存正文前读取 %s 快照，保留错误和原生序号', (source) => {
    const state = createOpenAiResponsesAggregateState('test');
    const streamContext = createStreamTransformContext('test');
    const usage = { promptTokens: 1, completionTokens: 2, totalTokens: 3 };
    const type = 'response.output_text.delta';
    for (const part of [{ output_index: 0, delta: 'Hello' }, { item_id: 'late', delta: ' World' }]) {
      serializeConvertedResponsesEvents({
        state, streamContext, usage, event: { responsesEventType: type, responsesPayload: { type, ...part } },
      });
    }
    const item = { type: 'message', id: 'late', content: [{ type: 'output_text', text: 'Hello World' }] };
    const error = { message: 'interrupted' };
    const response = { object: 'response', status: 'failed', error, output: [item] };
    const payload = source === 'response' ? response : source === 'error'
      ? { type: source, response, error } : { type: source, sequence_number: 9, response };
    const events = parseSsePayloads(failResponsesStream(state, streamContext, usage, payload));
    expect(events.at(-1)).toMatchObject({
      type: 'response.failed', ...(source === 'response.failed' && { sequence_number: 9 }),
      response: { status: 'failed', error, output_text: 'Hello World', output: [{ ...item, id: 'msg_0' }] },
    });
  });

  it.each(['failed', 'completed', 'incomplete'])('%s 快照的空字段保留已有正文、拒答和工具参数，并补入新项', (status) => {
    const state = createOpenAiResponsesAggregateState('test');
    const streamContext = createStreamTransformContext('test');
    const usage = { promptTokens: 2, completionTokens: 1, totalTokens: 3 };
    const args = '{"word":"test"}';
    const tool = { type: 'function_call', call_id: 'call_a', name: 'read' };
    const emit = (type: string, fields: object) => serializeConvertedResponsesEvents({
      state, streamContext, usage, event: { responsesEventType: type, responsesPayload: { type, ...fields } },
    });
    const message = { output_index: 0, item_id: 'msg_0' };
    emit('response.output_text.delta', { ...message, content_index: 0, delta: 'partial answer' });
    emit('response.refusal.delta', { ...message, content_index: 1, delta: 'declined' });
    emit('response.function_call_arguments.delta', { output_index: 1, call_id: tool.call_id, name: tool.name, delta: args });
    if (status === 'incomplete') {
      emit('response.output_text.done', { ...message, content_index: 0, text: '' });
      emit('response.content_part.done', { ...message, content_index: 1, part: { type: 'refusal', refusal: '' } });
      emit('response.function_call_arguments.done', { output_index: 1, call_id: tool.call_id, arguments: '' });
    }
    const extra = { type: 'message', id: 'msg_later', content: [{ type: 'output_text', text: ' later' }] };
    const response = { status, output: [
      { type: 'message', id: 'msg_0', content: [{ type: 'output_text', text: '' }, { type: 'refusal', refusal: '' }] },
      { ...tool, arguments: status === 'completed' ? '{}' : '' }, extra,
    ] };
    const lines = status === 'failed'
      ? failResponsesStream(state, streamContext, usage, { type: 'error', response, error: { message: 'interrupted' } })
      : emit('response.' + status, { response });
    expect(parseSsePayloads(lines).at(-1)).toMatchObject({ response: { status, output_text: 'partial answer later', output: [
      { content: [{ text: 'partial answer' }, { refusal: 'declined' }] }, { ...tool, arguments: args }, extra,
    ] } });
  });

  it.each([
    ['function_call', 'arguments', 'response.function_call_arguments.done'],
    ['custom_tool_call', 'input', 'response.custom_tool_call_input.done'],
  ])('补发 %s 完成事件时将对象参数编码为 JSON', (type, field, done) => {
    const args = { request: { ids: [1, 2] } };
    const lines = serializeConvertedResponsesEvents({
      state: createOpenAiResponsesAggregateState('gpt-test'),
      streamContext: createStreamTransformContext('gpt-test'),
      usage: { promptTokens: 1, completionTokens: 2, totalTokens: 3 },
      event: {
        responsesEventType: 'response.output_item.done',
        responsesPayload: {
          type: 'response.output_item.done', output_index: 0,
          item: { type, id: 'item_test', call_id: 'call_test', name: 'Nested', [field]: args },
        },
      },
    });
    expect(parseSsePayloads(lines)[0]).toMatchObject({ type: done, [field]: JSON.stringify(args) });
  });

  it('aggregates reasoning summary events into the completed response payload', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.reasoning_summary_part.added',
        responsesPayload: {
          type: 'response.reasoning_summary_part.added',
          item_id: 'rs_1',
          output_index: 0,
          summary_index: 0,
          part: {
            type: 'summary_text',
            text: '',
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.reasoning_summary_text.delta',
        responsesPayload: {
          type: 'response.reasoning_summary_text.delta',
          item_id: 'rs_1',
          output_index: 0,
          summary_index: 0,
          delta: 'Think ',
        },
      },
    });

    const completedLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_1',
            model: 'gpt-5',
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const payloads = parseSsePayloads(completedLines);
    const completed = completedResponse(payloads);
    expect(completed).toMatchObject({
      id: 'resp_1',
      output: [
        {
          id: 'rs_1',
          type: 'reasoning',
          summary: [
            {
              type: 'summary_text',
              text: 'Think ',
            },
          ],
        },
      ],
    });
  });

  it('keeps encrypted-only reasoning output items during stream aggregation', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.added',
        responsesPayload: {
          type: 'response.output_item.added',
          output_index: 0,
          item: {
            type: 'reasoning',
            encrypted_content: 'enc-only',
          },
        },
      },
    });

    const completedLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_enc_only',
            model: 'gpt-5',
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const payloads = parseSsePayloads(completedLines);
    const completed = completedResponse(payloads);
    const [reasoning] = protocolRecords(completed.output);
    expect(reasoning).toMatchObject({
      type: 'reasoning',
      encrypted_content: 'enc-only',
    });
    expect(reasoning.id).toMatch(/^rs_/);
  });

  it('starts a synthetic reasoning item when fallback streams only carry encrypted reasoning signatures', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const signatureLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        reasoningSignature: 'enc-stream-only',
      },
    });

    const signaturePayloads = parseSsePayloads(signatureLines);
    expect(signaturePayloads).toMatchObject([
      { type: 'response.created', sequence_number: 0 },
      { type: 'response.in_progress', sequence_number: 1 },
      {
        type: 'response.output_item.added',
        output_index: 0,
        item: {
          id: 'rs_0',
          type: 'reasoning',
          status: 'in_progress',
          summary: [],
          encrypted_content: 'enc-stream-only',
        },
      },
    ]);

    const completedLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_enc_stream_only',
            model: 'gpt-5',
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const payloads = parseSsePayloads(completedLines);
    const completed = completedResponse(payloads);
    expect(completed.output).toEqual([
      {
        id: 'rs_0',
        type: 'reasoning',
        status: 'completed',
        summary: [],
        encrypted_content: 'enc-stream-only',
      },
    ]);
  });

  it('emits response.output_item.added before synthetic reasoning summary events for delta-only reasoning streams', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        reasoningDelta: 'Think ',
      },
    });

    const events = parseSseEvents(lines);

    expect(events.map((entry) => entry.event)).toEqual([
      'response.created',
      'response.in_progress',
      'response.output_item.added',
      'response.reasoning_summary_part.added',
      'response.reasoning_summary_text.delta',
    ]);
    expect(events[2]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'rs_0',
        type: 'reasoning',
        status: 'in_progress',
        summary: [],
      },
    });
    expect(events[3]?.payload).toMatchObject({
      type: 'response.reasoning_summary_part.added',
      item_id: 'rs_0',
      output_index: 0,
      summary_index: 0,
      part: {
        type: 'summary_text',
        text: '',
      },
    });
    expect(events[4]?.payload).toMatchObject({
      type: 'response.reasoning_summary_text.delta',
      item_id: 'rs_0',
      output_index: 0,
      summary_index: 0,
      delta: 'Think ',
    });
  });

  it('keeps synthetic reasoning and message output items separate when reasoning arrives before content', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        reasoningDelta: 'plan first',
      },
    });

    const contentLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'final answer',
      },
    });

    const contentEvents = parseSseEvents(contentLines);
    expect(contentEvents.map((entry) => entry.event)).toEqual([
      'response.output_item.added',
      'response.content_part.added',
      'response.output_text.delta',
    ]);
    expect(contentEvents[0]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 1,
      item: {
        id: 'msg_1',
        type: 'message',
        content: [],
      },
    });

    const completedLines = completeResponsesStream(state, streamContext, usage);
    const payloads = parseSsePayloads(completedLines);
    const completed = completedResponse(payloads);
    expect(completed.output).toEqual([
      {
        id: 'rs_0',
        type: 'reasoning',
        status: 'completed',
        summary: [
          {
            type: 'summary_text',
            text: 'plan first',
          },
        ],
      },
      {
        id: 'msg_1',
        type: 'message',
        role: 'assistant',
        status: 'completed',
        content: [
          {
            type: 'output_text',
            text: 'final answer',
          },
        ],
      },
    ]);
    expect(completed.output_text).toBe('final answer');
  });

  it('keeps synthetic message and function call items separate when one event contains both', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'hello',
        toolCallDeltas: [{
          index: 0,
          id: 'call_1',
          name: 'Glob',
          argumentsDelta: '{}',
        }],
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.created',
      'response.in_progress',
      'response.output_item.added',
      'response.content_part.added',
      'response.output_text.delta',
      'response.output_item.added',
      'response.function_call_arguments.delta',
    ]);
    expect(events[5]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 1,
      item: {
        id: 'call_1',
        type: 'function_call',
        call_id: 'call_1',
        name: 'Glob',
        arguments: '',
      },
    });

    const completedLines = completeResponsesStream(state, streamContext, usage);
    const payloads = parseSsePayloads(completedLines);
    const completed = completedResponse(payloads);
    expect(completed.output).toEqual([
      {
        id: 'msg_0',
        type: 'message',
        role: 'assistant',
        status: 'completed',
        content: [
          {
            type: 'output_text',
            text: 'hello',
          },
        ],
      },
      {
        id: 'call_1',
        type: 'function_call',
        status: 'completed',
        call_id: 'call_1',
        name: 'Glob',
        arguments: '{}',
      },
    ]);
  });

  it('backfills missing parent events before sparse native function call argument deltas', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.function_call_arguments.delta',
        responsesPayload: {
          type: 'response.function_call_arguments.delta',
          output_index: 0,
          call_id: 'call_sparse',
          name: 'lookup',
          delta: '{"q":"x"}',
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.added',
      'response.function_call_arguments.delta',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        type: 'function_call',
        call_id: 'call_sparse',
        name: 'lookup',
      },
    });
  });

  it('preserves richer image_generation_call fields while aggregating progress events', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.image_generation_call.partial_image',
        responsesPayload: {
          type: 'response.image_generation_call.partial_image',
          item_id: 'img_1',
          output_index: 0,
          partial_image_index: 0,
          partial_image_b64: 'partial',
          background: 'transparent',
          output_format: 'png',
          quality: 'high',
          size: '1024x1024',
        },
      },
    });

    const completedLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.image_generation_call.completed',
        responsesPayload: {
          type: 'response.image_generation_call.completed',
          item_id: 'img_1',
          output_index: 0,
          result: 'final-image',
          background: 'transparent',
          output_format: 'png',
          quality: 'high',
          size: '1024x1024',
        },
      },
    });

    const payloads = parseSsePayloads(completedLines);
    const imageEvent = payloads.find((item) => item.type === 'response.image_generation_call.completed');
    expect(imageEvent).toBeTruthy();
    expect(state.outputItems[0]).toMatchObject({
      id: 'img_1',
      type: 'image_generation_call',
      status: 'completed',
      result: 'final-image',
      background: 'transparent',
      output_format: 'png',
      quality: 'high',
      size: '1024x1024',
      partial_images: [
        {
          partial_image_index: 0,
          partial_image_b64: 'partial',
        },
      ],
    });
  });

  it('emits response.output_item.done after native image generation completion', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.image_generation_call.completed',
        responsesPayload: {
          type: 'response.image_generation_call.completed',
          item_id: 'img_done_1',
          output_index: 0,
          result: 'image-final',
        },
      },
    });

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_image_done',
            model: 'gpt-5',
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.done',
      'response.completed',
    ]);
  });

  it('backfills native parent lifecycle events before forwarding sparse function call argument deltas', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.function_call_arguments.delta',
        responsesPayload: {
          type: 'response.function_call_arguments.delta',
          output_index: 0,
          call_id: 'call_sparse_1',
          name: 'Glob',
          delta: '{}',
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.added',
      'response.function_call_arguments.delta',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'call_sparse_1',
        type: 'function_call',
        call_id: 'call_sparse_1',
        name: 'Glob',
        arguments: '',
      },
    });
  });

  it('backfills native content part openers before forwarding sparse output_text.done events', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_text.done',
        responsesPayload: {
          type: 'response.output_text.done',
          output_index: 0,
          item_id: 'msg_sparse_1',
          text: 'hello world',
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.added',
      'response.content_part.added',
      'response.output_text.done',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'msg_sparse_1',
        type: 'message',
      },
    });
    expect(events[1]?.payload).toMatchObject({
      type: 'response.content_part.added',
      output_index: 0,
      item_id: 'msg_sparse_1',
      content_index: 0,
      part: {
        type: 'output_text',
        text: '',
      },
    });
    expect(events[2]?.payload).toMatchObject({
      type: 'response.output_text.done',
      output_index: 0,
      item_id: 'msg_sparse_1',
      text: 'hello world',
    });
  });

  it('preserves native message item ids when sparse content parts open the parent item', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.content_part.added',
        responsesPayload: {
          type: 'response.content_part.added',
          output_index: 0,
          item_id: 'msg_sparse_content_1',
          content_index: 0,
          part: {
            type: 'output_text',
            text: '',
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.added',
      'response.content_part.added',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'msg_sparse_content_1',
        type: 'message',
      },
    });
    expect(events[1]?.payload).toMatchObject({
      type: 'response.content_part.added',
      output_index: 0,
      item_id: 'msg_sparse_content_1',
      content_index: 0,
      part: {
        type: 'output_text',
        text: '',
      },
    });
  });

  it('emits canonical message done events before response.completed when recovering a sparse text stream', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'hello world',
      },
    });

    const completionLines = completeResponsesStream(state, streamContext, usage);
    const events = parseSseEvents(completionLines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.output_text.done',
      'response.content_part.done',
      'response.output_item.done',
      'response.completed',
      '[DONE]',
    ]);

    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_text.done',
      output_index: 0,
      item_id: 'msg_0',
      text: 'hello world',
    });
    expect(events[1]?.payload).toMatchObject({
      type: 'response.content_part.done',
      output_index: 0,
      item_id: 'msg_0',
      content_index: 0,
      part: {
        type: 'output_text',
        text: 'hello world',
      },
    });
    expect(events[2]?.payload).toMatchObject({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'msg_0',
        type: 'message',
        status: 'completed',
      },
    });
  });

  it('emits terminal done events before relaying an upstream response.completed event', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'hello world',
      },
    });

    const completionLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_done_1',
            model: 'gpt-5',
            usage: {
              input_tokens: 2,
              output_tokens: 4,
              total_tokens: 6,
            },
          },
        },
      },
    });

    const events = parseSseEvents(completionLines);
    expect(events.map((entry) => entry.event ?? 'data')).toEqual([
      'response.output_text.done',
      'response.content_part.done',
      'response.output_item.done',
      'response.completed',
    ]);
  });

  it('emits canonical reasoning done events before response.completed when recovering sparse reasoning output', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        reasoningSignature: 'enc-signature',
        reasoningDelta: 'plan first',
      },
    });

    const completionLines = completeResponsesStream(state, streamContext, usage);
    const events = parseSseEvents(completionLines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.reasoning_summary_text.done',
      'response.reasoning_summary_part.done',
      'response.output_item.done',
      'response.completed',
      '[DONE]',
    ]);

    expect(events[0]?.payload).toMatchObject({
      type: 'response.reasoning_summary_text.done',
      item_id: 'rs_0',
      output_index: 0,
      summary_index: 0,
      text: 'plan first',
    });
    expect(events[1]?.payload).toMatchObject({
      type: 'response.reasoning_summary_part.done',
      item_id: 'rs_0',
      output_index: 0,
      summary_index: 0,
      part: {
        type: 'summary_text',
        text: 'plan first',
      },
    });
    expect(events[2]?.payload).toMatchObject({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'rs_0',
        type: 'reasoning',
        status: 'completed',
        encrypted_content: 'enc-signature',
      },
    });
  });

  it('Responses 裸失败对象的部分输出进入终帧，保留原有错误且不再嵌套响应', () => {
    const state = createOpenAiResponsesAggregateState('test');
    state.nativeResponses = true;
    const payload = {
      id: 'resp_partial', object: 'response', status: 'failed',
      output: [{
        id: 'msg_partial', type: 'message', role: 'assistant', status: 'incomplete',
        content: [{ type: 'output_text', text: 'partial', annotations: [] }],
      }],
      error: { type: 'server_error', code: 'interrupted', message: 'interrupted' },
    };
    const events = parseSsePayloads(failResponsesStream(state, createStreamTransformContext('test'),
      { promptTokens: 2, completionTokens: 1, totalTokens: 3 }, payload));
    expect(events.at(-1)).toMatchObject({
      type: 'response.failed', response: { ...payload, output_text: 'partial' },
    });
    expect(events.at(-1)?.response).not.toHaveProperty('response');
  });

  it('emits canonical message done events before response.failed when failing a sparse text stream', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'partial answer',
      },
    });

    const failedLines = failResponsesStream(state, streamContext, usage, {
      error: {
        message: 'upstream stream failed',
      },
    });
    const events = parseSseEvents(failedLines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.output_text.done',
      'response.content_part.done',
      'response.output_item.done',
      'response.failed',
      '[DONE]',
    ]);

    expect(events[2]?.payload).toMatchObject({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'msg_0',
        type: 'message',
        status: 'failed',
      },
    });
    expect(events[3]?.payload).toMatchObject({
      type: 'response.failed',
      response: {
        status: 'failed',
        output_text: 'partial answer',
      },
      error: {
        message: 'upstream stream failed',
        type: 'upstream_error',
      },
    });
  });

  it.each([
    ['response.error', { type: 'response.failed', response: { status: 'failed', error: { code: 'quota', message: 'quota exceeded' } } }, 'quota exceeded'],
    ['top-level error first', { error: { message: 'outer' }, response: { error: { message: 'inner' } } }, 'outer'],
    ['top-level message', { type: 'error', message: 'plain' }, 'plain'],
    ['blank reason', { error: { message: ' ' }, response: { error: null } }, 'upstream stream failed'],
  ])('reports the upstream failure reason from %s', (_name, payload, message) => {
    const events = parseSseEvents(failResponsesStream(
      createOpenAiResponsesAggregateState('gpt-5'),
      createStreamTransformContext('gpt-5'),
      { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
      payload,
    ));
    expect(events.find((entry) => entry.event === 'response.failed')?.payload).toMatchObject({
      error: { message, type: 'upstream_error' },
    });
  });

  it('does not synthesize duplicate message done events after original text completion already arrived', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.added',
        responsesPayload: {
          type: 'response.output_item.added',
          output_index: 0,
          item: {
            id: 'msg_1',
            type: 'message',
            role: 'assistant',
            status: 'in_progress',
            content: [],
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.content_part.added',
        responsesPayload: {
          type: 'response.content_part.added',
          output_index: 0,
          item_id: 'msg_1',
          content_index: 0,
          part: {
            type: 'output_text',
            text: '',
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_text.delta',
        responsesPayload: {
          type: 'response.output_text.delta',
          output_index: 0,
          item_id: 'msg_1',
          delta: 'hello ',
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_text.done',
        responsesPayload: {
          type: 'response.output_text.done',
          output_index: 0,
          item_id: 'msg_1',
          text: 'hello world',
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.content_part.done',
        responsesPayload: {
          type: 'response.content_part.done',
          output_index: 0,
          item_id: 'msg_1',
          content_index: 0,
          part: {
            type: 'output_text',
            text: 'hello world',
          },
        },
      },
    });

    const completionLines = completeResponsesStream(state, streamContext, usage);
    const events = parseSseEvents(completionLines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.output_item.done',
      'response.completed',
      '[DONE]',
    ]);

    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'msg_1',
        type: 'message',
        status: 'completed',
      },
    });
    expect(events[1]?.payload).toMatchObject({
      type: 'response.completed',
      response: {
        status: 'completed',
        output_text: 'hello world',
      },
    });
  });

  it('backfills missing native content_part.done even after output_item.done already marks the message completed', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.content_part.added',
        responsesPayload: {
          type: 'response.content_part.added',
          output_index: 0,
          item_id: 'msg_native_done_1',
          content_index: 0,
          part: {
            type: 'output_text',
            text: '',
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_text.done',
        responsesPayload: {
          type: 'response.output_text.done',
          output_index: 0,
          item_id: 'msg_native_done_1',
          text: 'hello world',
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.done',
        responsesPayload: {
          type: 'response.output_item.done',
          output_index: 0,
          item: {
            id: 'msg_native_done_1',
            type: 'message',
            status: 'completed',
          },
        },
      },
    });

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_native_done_1',
            model: 'gpt-5',
            usage: {
              input_tokens: 2,
              output_tokens: 4,
              total_tokens: 6,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.completed',
    ]);
  });

  it('does not synthesize duplicate reasoning done events after original reasoning completion already arrived', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.added',
        responsesPayload: {
          type: 'response.output_item.added',
          output_index: 0,
          item: {
            id: 'rs_1',
            type: 'reasoning',
            status: 'in_progress',
            summary: [],
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.reasoning_summary_part.added',
        responsesPayload: {
          type: 'response.reasoning_summary_part.added',
          item_id: 'rs_1',
          output_index: 0,
          summary_index: 0,
          part: {
            type: 'summary_text',
            text: '',
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.reasoning_summary_text.delta',
        responsesPayload: {
          type: 'response.reasoning_summary_text.delta',
          item_id: 'rs_1',
          output_index: 0,
          summary_index: 0,
          delta: 'plan ',
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.reasoning_summary_text.done',
        responsesPayload: {
          type: 'response.reasoning_summary_text.done',
          item_id: 'rs_1',
          output_index: 0,
          summary_index: 0,
          text: 'plan first',
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.reasoning_summary_part.done',
        responsesPayload: {
          type: 'response.reasoning_summary_part.done',
          item_id: 'rs_1',
          output_index: 0,
          summary_index: 0,
          part: {
            type: 'summary_text',
            text: 'plan first',
          },
        },
      },
    });

    const completionLines = completeResponsesStream(state, streamContext, usage);
    const events = parseSseEvents(completionLines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.output_item.done',
      'response.completed',
      '[DONE]',
    ]);

    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'rs_1',
        type: 'reasoning',
        status: 'completed',
      },
    });
    expect(events[1]?.payload).toMatchObject({
      type: 'response.completed',
      response: {
        status: 'completed',
        output: [
          {
            id: 'rs_1',
            type: 'reasoning',
            status: 'completed',
            summary: [
              {
                type: 'summary_text',
                text: 'plan first',
              },
            ],
          },
        ],
      },
    });
  });

  it('emits terminal done events before forwarding an upstream response.completed event', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'hello world',
      },
    });

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_1',
            model: 'gpt-5',
            usage: {
              input_tokens: 2,
              output_tokens: 4,
              total_tokens: 6,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_text.done',
      'response.content_part.done',
      'response.output_item.done',
      'response.completed',
    ]);
  });

  it('closes reasoning summary parts before forwarding an upstream response.completed event', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        reasoningDelta: 'Think ',
      },
    });

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_reasoning_done',
            model: 'gpt-5',
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.reasoning_summary_text.done',
      'response.reasoning_summary_part.done',
      'response.output_item.done',
      'response.completed',
    ]);
  });

  it('preserves terminal response output from sparse response.incomplete payloads', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.incomplete',
        responsesPayload: {
          type: 'response.incomplete',
          response: {
            id: 'resp_sparse_incomplete',
            model: 'gpt-5',
            status: 'incomplete',
            output: [
              {
                id: 'msg_sparse_incomplete',
                type: 'message',
                role: 'assistant',
                status: 'incomplete',
                content: [
                  {
                    type: 'output_text',
                    text: 'partial answer',
                  },
                ],
              },
            ],
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.at(-1)?.payload).toMatchObject({
      type: 'response.incomplete',
      response: {
        id: 'resp_sparse_incomplete',
        status: 'incomplete',
        output_text: 'partial answer',
        output: [
          {
            id: 'msg_sparse_incomplete',
            type: 'message',
            role: 'assistant',
            status: 'incomplete',
            content: [
              {
                type: 'output_text',
                text: 'partial answer',
              },
            ],
          },
        ],
      },
    });
  });

  it('preserves response.incomplete as a first-class terminal event', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 2,
      completionTokens: 4,
      totalTokens: 6,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'partial answer',
      },
    });

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.incomplete',
        responsesPayload: {
          type: 'response.incomplete',
          response: {
            id: 'resp_incomplete_1',
            model: 'gpt-5',
            status: 'incomplete',
            incomplete_details: {
              reason: 'max_output_tokens',
            },
            usage: {
              input_tokens: 2,
              output_tokens: 4,
              total_tokens: 6,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_text.done',
      'response.content_part.done',
      'response.output_item.done',
      'response.incomplete',
    ]);
    expect(events[3]?.payload).toMatchObject({
      type: 'response.incomplete',
      response: {
        id: 'resp_incomplete_1',
        status: 'incomplete',
        incomplete_details: {
          reason: 'max_output_tokens',
        },
        output_text: 'partial answer',
      },
    });
  });

  it('closes every unterminated message part and only emits output_text.done for text parts', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.added',
        responsesPayload: {
          type: 'response.output_item.added',
          output_index: 0,
          item: {
            id: 'msg_multi_1',
            type: 'message',
            role: 'assistant',
            status: 'in_progress',
            content: [],
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.content_part.added',
        responsesPayload: {
          type: 'response.content_part.added',
          output_index: 0,
          item_id: 'msg_multi_1',
          content_index: 0,
          part: {
            type: 'refusal',
            text: 'no',
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.content_part.added',
        responsesPayload: {
          type: 'response.content_part.added',
          output_index: 0,
          item_id: 'msg_multi_1',
          content_index: 1,
          part: {
            type: 'output_text',
            text: 'yes',
          },
        },
      },
    });

    const lines = completeResponsesStream(state, streamContext, usage);
    const events = parseSseEvents(lines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.content_part.done',
      'response.output_text.done',
      'response.content_part.done',
      'response.output_item.done',
      'response.completed',
      '[DONE]',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.content_part.done',
      content_index: 0,
      part: {
        type: 'refusal',
        text: 'no',
      },
    });
    expect(events[1]?.payload).toMatchObject({
      type: 'response.output_text.done',
      item_id: 'msg_multi_1',
      text: 'yes',
    });
    expect(events[2]?.payload).toMatchObject({
      type: 'response.content_part.done',
      content_index: 1,
      part: {
        type: 'output_text',
        text: 'yes',
      },
    });
  });

  it('closes every unterminated reasoning summary part before completion', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.added',
        responsesPayload: {
          type: 'response.output_item.added',
          output_index: 0,
          item: {
            id: 'rs_multi_1',
            type: 'reasoning',
            status: 'in_progress',
            summary: [],
          },
        },
      },
    });

    for (const [summaryIndex, text] of [[0, 'first'], [1, 'second']] as const) {
      serializeConvertedResponsesEvents({
        state,
        streamContext,
        usage,
        event: {
          responsesEventType: 'response.reasoning_summary_part.added',
          responsesPayload: {
            type: 'response.reasoning_summary_part.added',
            item_id: 'rs_multi_1',
            output_index: 0,
            summary_index: summaryIndex,
            part: {
              type: 'summary_text',
              text,
            },
          },
        },
      });
    }

    const lines = completeResponsesStream(state, streamContext, usage);
    const events = parseSseEvents(lines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.reasoning_summary_text.done',
      'response.reasoning_summary_part.done',
      'response.reasoning_summary_text.done',
      'response.reasoning_summary_part.done',
      'response.output_item.done',
      'response.completed',
      '[DONE]',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.reasoning_summary_text.done',
      summary_index: 0,
      text: 'first',
    });
    expect(events[2]?.payload).toMatchObject({
      type: 'response.reasoning_summary_text.done',
      summary_index: 1,
      text: 'second',
    });
  });

  it('emits a generic output_item.done for native image generation items that completed earlier', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.image_generation_call.completed',
        responsesPayload: {
          type: 'response.image_generation_call.completed',
          item_id: 'img_terminal_1',
          output_index: 0,
          result: 'final-image',
        },
      },
    });

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_image_done_1',
            model: 'gpt-5',
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.done',
      'response.completed',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'img_terminal_1',
        type: 'image_generation_call',
        status: 'completed',
        result: 'final-image',
      },
    });
  });

  it('does not synthesize duplicate tool input done events after original tool completion already arrived', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.added',
        responsesPayload: {
          type: 'response.output_item.added',
          output_index: 0,
          item: {
            id: 'fc_done_1',
            type: 'function_call',
            status: 'in_progress',
            call_id: 'fc_done_1',
            name: 'browser',
            arguments: '',
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.function_call_arguments.done',
        responsesPayload: {
          type: 'response.function_call_arguments.done',
          item_id: 'fc_done_1',
          call_id: 'fc_done_1',
          output_index: 0,
          name: 'browser',
          arguments: '{"url":"https://example.com"}',
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.output_item.added',
        responsesPayload: {
          type: 'response.output_item.added',
          output_index: 1,
          item: {
            id: 'ct_done_1',
            type: 'custom_tool_call',
            status: 'in_progress',
            call_id: 'ct_done_1',
            name: 'browser',
            input: '',
          },
        },
      },
    });

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.custom_tool_call_input.done',
        responsesPayload: {
          type: 'response.custom_tool_call_input.done',
          item_id: 'ct_done_1',
          call_id: 'ct_done_1',
          output_index: 1,
          name: 'browser',
          input: 'open example.com',
        },
      },
    });

    const lines = completeResponsesStream(state, streamContext, usage);
    const events = parseSseEvents(lines);

    expect(events.map((entry) => entry.event ?? (entry.payload === '[DONE]' ? '[DONE]' : 'data'))).toEqual([
      'response.output_item.done',
      'response.output_item.done',
      'response.completed',
      '[DONE]',
    ]);
  });

  it('keeps synthetic reasoning and message items separate when reasoning arrives before visible text', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        reasoningDelta: 'think first',
      },
    });

    const messageLines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'visible answer',
      },
    });

    const messageEvents = parseSseEvents(messageLines);
    expect(messageEvents[0]?.payload).toMatchObject({
      type: 'response.output_item.added',
      item: {
        type: 'message',
      },
    });

    const completionLines = completeResponsesStream(state, streamContext, usage);
    const completionPayloads = parseSsePayloads(completionLines);
    const completed = completedResponse(completionPayloads);
    const output = protocolRecords(completed.output);
    expect(output).toHaveLength(2);
    expect(output.find((item) => item.type === 'reasoning')).toMatchObject({
      type: 'reasoning',
      summary: [{ type: 'summary_text', text: 'think first' }],
    });
    expect(output.find((item) => item.type === 'message')).toMatchObject({
      type: 'message',
      content: [{ type: 'output_text', text: 'visible answer' }],
    });
    expect(completed.output_text).toBe('visible answer');
  });

  it('keeps synthetic message and tool call items separate when content and tool deltas arrive together', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        contentDelta: 'hi',
        toolCallDeltas: [{
          index: 0,
          id: 'call_1',
          name: 'Glob',
          argumentsDelta: '{"pattern":"README*"}',
        }],
      },
    });

    const completionLines = completeResponsesStream(state, streamContext, usage);
    const completionPayloads = parseSsePayloads(completionLines);
    const completed = completedResponse(completionPayloads);
    const output = protocolRecords(completed.output);
    expect(output).toHaveLength(2);
    expect(output.find((item) => item.type === 'message')).toMatchObject({
      type: 'message',
      content: [{ type: 'output_text', text: 'hi' }],
    });
    expect(output.find((item) => item.type === 'function_call')).toMatchObject({
      type: 'function_call',
      call_id: 'call_1',
      name: 'Glob',
      arguments: '{"pattern":"README*"}',
    });
  });

  it('backfills missing output_item.added before sparse native function_call argument events', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.function_call_arguments.delta',
        responsesPayload: {
          type: 'response.function_call_arguments.delta',
          output_index: 0,
          call_id: 'call_sparse_1',
          name: 'Glob',
          delta: '{"pattern":"README*"}',
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.added',
      'response.function_call_arguments.delta',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        type: 'function_call',
        call_id: 'call_sparse_1',
        name: 'Glob',
      },
    });
  });

  it('emits a generic output_item.done for native image_generation completion before response.completed', () => {
    const state = createOpenAiResponsesAggregateState('gpt-5');
    const streamContext = createStreamTransformContext('gpt-5');
    const usage = {
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    };

    serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.image_generation_call.completed',
        responsesPayload: {
          type: 'response.image_generation_call.completed',
          output_index: 0,
          item_id: 'img_1',
          result: 'image-result',
        },
      },
    });

    const lines = serializeConvertedResponsesEvents({
      state,
      streamContext,
      usage,
      event: {
        responsesEventType: 'response.completed',
        responsesPayload: {
          type: 'response.completed',
          response: {
            id: 'resp_image_1',
            model: 'gpt-5',
            usage: {
              input_tokens: 1,
              output_tokens: 2,
              total_tokens: 3,
            },
          },
        },
      },
    });

    const events = parseSseEvents(lines);
    expect(events.map((entry) => entry.event)).toEqual([
      'response.output_item.done',
      'response.completed',
    ]);
    expect(events[0]?.payload).toMatchObject({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'img_1',
        type: 'image_generation_call',
        status: 'completed',
        result: 'image-result',
      },
    });
  });
});
