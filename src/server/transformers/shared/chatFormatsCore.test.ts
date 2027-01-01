import { describe, expect, it } from 'vitest';

import { anthropicMessagesStream } from '../anthropic/messages/streamBridge.js';
import { openAiChatStream } from '../openai/chat/streamBridge.js';
import {
  convertClaudeRequestToOpenAiBody,
  createClaudeDownstreamContext,
  createStreamTransformContext,
  normalizeGeminiCandidate,
  normalizeUpstreamFinalResponse,
  normalizeUpstreamStreamEvent,
  orderedStreamEvents,
  normalizeStopReason,
  parseDownstreamChatRequest,
  pullSseEventsWithDone,
  serializeFinalResponse,
  serializeNormalizedStreamEvent,
  type NormalizedFinalResponse,
} from './chatFormatsCore.js';

function parseOpenAiSsePayload(lines: string[]): Record<string, unknown> {
  const dataLine = lines.find((line) => line.startsWith('data: ') && line.trim() !== 'data: [DONE]');
  if (!dataLine) {
    throw new Error('expected serialized SSE payload');
  }
  return JSON.parse(dataLine.slice(6)) as Record<string, unknown>;
}

describe('chatFormatsCore inline think parsing', () => {
  it.each([
    { order: ['id', 'index'], parts: ['No ', 'way'], end: 'done' },
    { order: ['index', 'id'], parts: ['No ', 'way'], end: 'done' },
    { order: ['id', 'index', 'id', 'index'], parts: ['N', 'o ', 'wa', 'y'], end: 'completed' },
  ])('Responses 拒答按到达顺序合并独立分片 $order，归属由 $end 确认', ({ order, parts, end }) => {
    const context = createStreamTransformContext('test');
    const events = [
      ...order.map((key, i) => ({
        type: 'response.refusal.delta', ...(key === 'id' ? { item_id: 'msg' } : { output_index: 0 }), delta: parts[i],
      })),
      ...(end === 'done' ? [{ type: 'response.refusal.done', item_id: 'msg', output_index: 0, refusal: 'No way' }] : []),
      { type: 'response.completed', response: { output: [
        { type: 'message', id: 'msg', content: [{ type: 'refusal', refusal: 'No way' }] },
      ] } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.refusalDelta).filter(Boolean)).toEqual(parts);
  });

  it('拒答按消息和内容块分别补差，相同的显式增量都要交付', () => {
    const context = createStreamTransformContext('test');
    const delta = { type: 'response.refusal.delta', item_id: 'a', delta: 'No' };
    const done = { type: 'response.refusal.done', item_id: 'a', output_index: 0, refusal: 'NoNo!' };
    const events = [
      delta, delta, { ...delta, content_index: 1 }, { type: delta.type, output_index: 1, delta: 'No' },
      done, { ...done, content_index: 1, refusal: 'No?' }, { ...done, item_id: 'b', output_index: 1, refusal: 'No.' },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.refusalDelta)).toEqual(['No', 'No', 'No', 'No', '!', '?', '.']);
  });

  it('仅带 ID 的拒答快照不会抢占另一条消息的下标 0', () => {
    const context = createStreamTransformContext('test');
    const events = [
      { type: 'response.refusal.delta', output_index: 0, delta: 'No' },
      { type: 'response.refusal.delta', item_id: 'b', delta: 'No' },
      { type: 'response.output_item.done', item: { type: 'message', id: 'b', content: [{ type: 'refusal', refusal: 'No' }] } },
      { type: 'response.refusal.done', item_id: 'a', output_index: 0, refusal: 'No.' },
      { type: 'response.refusal.done', item_id: 'b', output_index: 1, refusal: 'No?' },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.refusalDelta)).toEqual(['No', 'No', undefined, '.', '?']);
  });

  it.each(['output_text.done', 'output_item.done', 'completed'])('Responses %s 合并先有下标后有 ID 的同一段正文', (source) => {
    const context = createStreamTransformContext('test');
    const item = { type: 'message', id: 'msg', content: [{ type: 'output_text', text: 'Hello World!' }] };
    const events = [
      { type: 'response.output_text.delta', output_index: 0, delta: 'Hello' },
      { type: 'response.output_text.delta', item_id: item.id, delta: ' World' },
      ...(source === 'output_text.done' ? [{ type: 'response.output_text.done', item_id: item.id, text: 'Hello World!' }] : []),
      ...(source === 'output_item.done' ? [{ type: 'response.output_item.done', item }] : []),
      { type: 'response.completed', response: { status: 'completed', output: [item] } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).filter(Boolean)).toEqual(['Hello', ' World', '!']);
  });

  it.each([
    { order: ['id', 'index'], done: { item_id: 'msg', output_index: 0 } },
    { order: ['id', 'index'], done: { item_id: 'msg' } },
    { order: ['index', 'id', 'index', 'id'], done: { item_id: 'msg', output_index: 0 } },
    { order: ['id', 'index', 'id', 'index'], done: { item_id: 'msg' } },
    { order: ['id', 'index', 'id', 'index'], done: { output_index: 0 } },
  ])('Responses 依到达顺序合并正文 $order，完成标识=$done', ({ order, done }) => {
    const context = createStreamTransformContext('test');
    const parts = order.length === 2 ? ['Hello', ' World'] : ['He', 'llo', ' Wo', 'rld'];
    const events = [
      ...order.map((key, i) => ({
        type: 'response.output_text.delta', ...(key === 'id' ? { item_id: 'msg' } : { output_index: 0 }), delta: parts[i],
      })),
      { type: 'response.output_text.done', ...done, text: 'Hello World!' },
      { type: 'response.completed', response: { output_text: 'Hello World!' } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).filter(Boolean)).toEqual([...parts, '!']);
  });

  it.each([
    { status: 'completed', id: 'msg', expected: '!' },
    { status: 'incomplete', id: 'msg', expected: '!' },
    { status: 'completed', id: 'other', expected: 'Hello!' },
    { status: 'completed', id: '', expected: 'Hello!' },
    { status: 'completed', id: '', output_text: 'Hello!', expected: '!' },
  ])('仅有下标的完成快照等待 $status 确认归属，ID=$id，扁平正文=$output_text', ({ status, id, output_text, expected }) => {
    const context = createStreamTransformContext('test');
    const item = { type: 'message', id, content: [{ type: 'output_text', text: 'Hello!' }] };
    const events = [
      { type: 'response.output_text.delta', item_id: 'msg', delta: 'Hello' },
      { type: 'response.output_text.done', output_index: 0, text: 'Hello!' },
      { type: 'response.' + status, response: { output: id ? [item] : [], output_text } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta)).toEqual(['Hello', undefined, expected]);
  });

  it.each(['msg', 'other'])('仅有下标的 output_item.done 在配对事件确认 ID 为 %s 时交付一次', (id) => {
    const context = createStreamTransformContext('test');
    const item = { type: 'message', content: [{ type: 'output_text', text: 'Hello!' }] };
    const events = [
      { type: 'response.output_text.delta', item_id: 'msg', delta: 'Hello' },
      { type: 'response.output_item.done', output_index: 0, item },
      { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id, content: [] } },
      { type: 'response.completed', response: { output: [{ ...item, id }] } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta)).toEqual(['Hello', undefined, id === 'msg' ? '!' : 'Hello!', undefined]);
  });

  it('仅有下标的完成快照没有匹配的正文前缀时立即交付', () => {
    const context = createStreamTransformContext('test');
    const events = [
      { type: 'response.output_text.delta', item_id: 'msg', delta: 'Hello' },
      { type: 'response.output_text.done', output_index: 0, text: 'World' },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta)).toEqual(['Hello', 'World']);
  });

  it('交错的正文仅在扁平终帧确认时，按实际到达顺序补差', () => {
    const context = createStreamTransformContext('test');
    const events = [
      { type: 'response.output_text.delta', item_id: 'msg', delta: 'He' },
      { type: 'response.output_text.delta', output_index: 0, delta: 'll' },
      { type: 'response.output_text.delta', item_id: 'msg', delta: 'o' },
      { type: 'response.completed', response: { output: [], output_text: 'Hello!' } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).join('')).toBe('Hello!');
  });

  it('Responses 终帧仅列出已知的第二条消息时不把数组位置当作显式下标', () => {
    const context = createStreamTransformContext('test');
    const events = [
      { type: 'response.output_text.delta', output_index: 0, delta: 'A' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'B' },
      { type: 'response.completed', response: { output: [{ type: 'message', id: 'b', content: [{ type: 'output_text', text: 'B!' }] }] } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).join('')).toBe('AB!');
  });

  it('Responses 的下标和 ID 分属两个输出项时按各自的完成快照补差', () => {
    const context = createStreamTransformContext('test');
    const message = (id: string, text: string) => ({ type: 'message', id, content: [{ type: 'output_text', text }] });
    const events = [
      { type: 'response.output_text.delta', output_index: 0, delta: 'First' },
      { type: 'response.output_text.delta', item_id: 'b', delta: 'Second' },
      { type: 'response.completed', response: { status: 'completed', output: [message('a', 'First!'), message('b', 'Second?')] } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).join('')).toBe('FirstSecond!?');
  });

  it.each([
    ['Hello\n\nWorld', ''],
    ['Hello\n\nWorld!', '!'],
    ['Hello\n\nWorld\n\nTail', '\n\nTail'],
    ['Hello\nWorld!', '!'],
    ['HelloWorld!', '!'],
  ])('Responses 扁平终帧 %j 只补消息分隔符之后尚未交付的正文', (output_text, suffix) => {
    const context = createStreamTransformContext('test');
    const events = [
      { type: 'response.output_text.delta', output_index: 0, delta: 'Hello' },
      { type: 'response.output_text.delta', output_index: 1, delta: 'World' },
      { type: 'response.completed', response: { status: 'completed', output: [], output_text } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).filter(Boolean)).toEqual(['Hello', 'World', suffix].filter(Boolean));
  });

  it.each([false, true])('Responses 重放扁平正文或补回消息列表时只交付新增文字，先发增量 %s', (partial) => {
    const context = createStreamTransformContext('test');
    if (partial) normalizeUpstreamStreamEvent({
      type: 'response.output_text.delta', item_id: 'msg', output_index: 0, delta: 'He',
    }, context, 'test');
    const send = (response: object) => normalizeUpstreamStreamEvent({
      type: 'response.completed', response: { id: 'resp', status: 'completed', ...response },
    }, context, 'test').contentDelta;
    const text = ['Hello', 'Hello', 'Hello!', 'Hello!'].map((output_text) => send({ output_text, output: [] }));
    expect(send({ usage: { output_tokens: 3 } })).toBeUndefined();
    expect(send({ output_text: 'Hello!' })).toBeUndefined();
    expect(send({ output: [] })).toBeUndefined();
    expect(text.filter(Boolean)).toEqual([partial ? 'llo' : 'Hello', '!']);
    const message = { type: 'message', id: 'msg', content: [{ type: 'output_text', text: 'Hello! Welcome' }] };
    expect(send({ output: [message] })).toBe(' Welcome');
  });

  it('Responses 仅扣除同一响应扁平快照已交付的内容，分隔符不占用下一条消息的正文', () => {
    const context = createStreamTransformContext('test');
    const send = (type: string, response: object) => normalizeUpstreamStreamEvent({ type, response }, context, 'test').contentDelta;
    const output = ['A', 'B', 'C'].map((text) => ({ type: 'message', content: [{ type: 'output_text', text }] }));
    expect(send('response.completed', { id: 'r', output_text: 'A\n\nB' })).toBe('A\n\nB');
    expect(send('response.incomplete', { id: 'other', output_text: 'A\n\nB' })).toBe('A\n\nB');
    expect(send('response.completed', { id: 'other', output })).toBe('C');
  });

  it.each([
    { type: 'response.output_item.done', id: 'first' },
    { type: 'response.completed', id: 'first' },
    { type: 'response.completed', id: undefined },
  ])('Responses 扁平正文只抵扣原消息，不截断其他消息的相同前缀，$type，原消息 ID $id', ({ type, id }) => {
    const flat = (output_text: string) => ({ type: 'response.completed', response: { id: 'r', output_text } });
    const message = (id: string, text: string) => ({ type: 'message', id, content: [{ type: 'output_text', text }] });
    const second = message('second', 'Hello again');
    const done = type === 'response.completed'
      ? { type, response: { id: 'r', output: [{ ...second, output_index: 2 }] } }
      : { type, output_index: 2, item: second };
    const prefix = [
      { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id, content: [] } },
      flat('Hello'),
      { type: 'response.output_text.delta', output_index: 2, item_id: 'second', delta: 'He' },
      done, done,
    ];
    const run = (...tail: object[]) => {
      const context = createStreamTransformContext('test');
      return [...prefix, ...tail].map((event) => normalizeUpstreamStreamEvent(event, context, 'test').contentDelta);
    };
    const expected = [undefined, 'Hello', 'He', 'llo again', undefined];
    expect(run(flat('HelloHello again'))).toEqual([...expected, undefined]);
    expect(run(
      { type: 'response.output_text.delta', item_id: 'first', delta: ' ag' },
      { type: 'response.output_item.done', output_index: 0, item: message('first', 'Hello again') },
    )).toEqual([...expected, ' ag', 'ain']);
  });

  it('Responses 在扁平完成帧后追加实时增量，下一份快照不重复计入这些增量', () => {
    const context = createStreamTransformContext('test');
    const live = (delta: string) => ({ type: 'response.output_text.delta', item_id: 'm', output_index: 0, delta });
    const flat = (output_text: string) => ({ type: 'response.completed', response: { id: 'r', output_text } });
    const frames = [live('A'), flat('A'), live('B'), flat('AB!'), live('C'), flat('AB!C')];
    expect(frames.map((frame) => normalizeUpstreamStreamEvent(frame, context, 'test').contentDelta).join(''))
      .toBe('AB!C');
  });

  it('Responses 扁平快照后又收到下一条消息的增量，补齐列表时两侧分别扣除已发前缀', () => {
    const context = createStreamTransformContext('test');
    const send = (frame: object) => normalizeUpstreamStreamEvent(frame, context, 'test');
    const message = (id: string, text: string) => ({ type: 'message', id, content: [{ type: 'output_text', text }] });
    send({ type: 'response.completed', response: { id: 'r', output_text: 'A' } });
    send({ type: 'response.output_text.delta', output_index: 2, item_id: 'last', delta: 'B' });
    const call = { type: 'function_call', call_id: 'read', name: 'read', arguments: '{}' };
    const output = [message('first', 'A+'), call, message('last', 'B!')];
    const end = send({ type: 'response.completed', response: { id: 'r', output } });
    expect(orderedStreamEvents(end).map((event) => event.contentDelta ?? event.toolCallDeltas?.[0].id))
      .toEqual(['+', 'read', '!']);
  });

  it.each(['Hel', 'Hello'])('Responses 扁平帧确认 %s 后仍保留另一条消息的相同前缀', (delta) => {
    const context = createStreamTransformContext('test');
    const send = (frame: object) => normalizeUpstreamStreamEvent(frame, context, 'test').contentDelta;
    const message = { type: 'message', id: 'other', content: [] };
    send({ type: 'response.output_text.delta', item_id: 'first', output_index: 0, delta });
    send({ type: 'response.output_item.added', output_index: 2, item: message });
    send({ type: 'response.completed', response: { id: 'r', output_text: 'Hello' } });
    const output = [{ ...message, content: [{ type: 'output_text', text: 'Hello again' }] }];
    expect(send({ type: 'response.completed', response: { id: 'r', output } })).toBe('Hello again');
  });

  it.each(['\n', '\n\n'])('Responses 整包在消息间添加分隔符 %j 时仍按块交付正文、拒答和工具', (separator) => {
    const message = (text: string) => ({
      type: 'message', content: [{ type: 'refusal', refusal: 'R' + text }, { type: 'output_text', text }],
    });
    const call = { type: 'function_call', call_id: 'call', name: 'read', arguments: '{}' };
    const result = normalizeUpstreamFinalResponse({
      object: 'response', output: [message('A'), call, message('B')], output_text: 'A' + separator + 'B',
    }, 'test');
    expect(result.contentBlocks).toEqual([
      { type: 'refusal', text: 'RA' }, { type: 'text', text: 'A' }, { type: 'tool', index: 0 },
      { type: 'refusal', text: 'RB' }, { type: 'text', text: 'B' },
    ]);
  });

  it.each([' A', '<th'])('Responses 解析器暂存的 %j 在两次拒答之间交付', (text) => {
    const context = createStreamTransformContext('test');
    const send = (frame: object) => normalizeUpstreamStreamEvent(frame, context, 'test');
    send({ type: 'response.output_text.delta', item_id: 'm', output_index: 0, content_index: 1, delta: text[0] });
    const content = [{ type: 'refusal', refusal: 'R' }, { type: 'output_text', text }, { type: 'refusal', refusal: 'S' }];
    const output = [{ type: 'message', id: 'm', content }];
    const end = send({ type: 'response.completed', response: { output } });
    expect(orderedStreamEvents(end).map((event) => event.contentDelta ?? event.refusalDelta)).toEqual(['R', text, 'S']);
  });

  it('Responses 两侧正文相同时，末条已交付不能抵掉工具前的正文', () => {
    const context = createStreamTransformContext('test');
    const send = (payload: object) => normalizeUpstreamStreamEvent(payload, context, 'test');
    const message = (id: string) => ({ type: 'message', id, content: [{ type: 'output_text', text: '相同' }] });
    const call = { type: 'function_call', call_id: 'call', name: 'read', arguments: '{}' };
    expect(send({ type: 'response.output_text.delta', output_index: 2, item_id: 'last', delta: '相同' }).contentDelta)
      .toBe('相同');
    const end = send({ type: 'response.completed', response: { output: [message('first'), call, message('last')] } });
    expect(orderedStreamEvents(end).map((event) => event.contentDelta ?? event.toolCallDeltas?.[0].id))
      .toEqual(['相同', 'call']);
  });

  it('Responses 混合有下标和无下标增量时，扁平终帧只补未发送的文本', () => {
    const context = createStreamTransformContext('test');
    const events = [
      { type: 'response.output_text.delta', output_index: 0, item_id: 'first', delta: 'First' },
      { type: 'response.output_text.delta', item_id: 'second', delta: 'Second' },
      { type: 'response.completed', response: { status: 'completed', output_text: 'FirstSecond!' } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).join('')).toBe('FirstSecond!');
  });

  it.each(['completed', 'incomplete'])('Responses %s 按 item_id 补齐无下标的增量，仍交付只有终帧才出现的正文', (status) => {
    const context = createStreamTransformContext('test');
    const message = (id: string, text: string) => ({ type: 'message', id, content: [{ type: 'output_text', text }] });
    const events = [
      { type: 'response.output_text.delta', item_id: 'msg', delta: 'Hello' },
      { type: 'response.output_text.delta', item_id: 'other', delta: ' World' },
      { type: 'response.output_text.done', item_id: 'msg', output_index: 1, text: 'Hello' },
      { type: 'response.' + status, response: { status, output: [
        { type: 'reasoning', summary: [] }, message('msg', 'Hello'), message('other', ' World!'), message('tail', ' end'),
      ] } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).join('')).toBe('Hello World! end');
  });

  it('Messages 工具在结束前不发送初值，参数增量优先于初值', () => {
    const context = createStreamTransformContext('test');
    const send = (type: string, fields: object = {}) => normalizeUpstreamStreamEvent({ type, index: 2, ...fields }, context, 'test');
    const start = (input: object) => send('content_block_start', { content_block: { type: 'tool_use', id: 'call', name: 'read', input } });
    expect(start({ old: 1 }).toolCallDeltas).toEqual([{ index: 0, id: 'call', name: 'read' }]);
    expect(send('content_block_delta', { delta: { type: 'input_json_delta', partial_json: '{' } }).toolCallDeltas)
      .toEqual([{ index: 0, argumentsDelta: '{' }]);
    expect(send('content_block_stop').toolCallDeltas).toBeUndefined();
    expect(start({}).toolCallDeltas?.[0].argumentsDelta).toBeUndefined();
    expect(send('content_block_stop').toolCallDeltas).toEqual([{ index: 1, argumentsDelta: '{}' }]);
    expect(send('content_block_stop').toolCallDeltas).toBeUndefined();
  });

  describe.each(['openai-chat', 'mixed'] as const)('Chat 流式分段正文 %s', (format) => {
    const text = (text: string) => ({ type: 'text', text });
    const nested = format === 'openai-chat' ? { parts: [text('划')] } : { completion: '划' };
    const nestedReasoning = format === 'openai-chat'
      ? { parts: [{ type: 'reasoning', reasoning: '思' }, { output_text: '计' }] }
      : { delta: { content: [{ thought: true, text: '思' }, { type: 'thinking_delta', text: '考' }, { partial_json: '计' }] } };
    it.each([
      { name: '与 reasoning_content 相同', content: [text('计划')], field: 'reasoning_content', expected: undefined },
      { name: '与 reasoning 相同', content: [text('计'), nested], field: 'reasoning', expected: undefined },
      {
        name: '比较时跳过推理段',
        content: [{ type: 'reasoning', text: '思' }, text('计划'), { type: 'thinking', text: '考' }],
        field: 'reasoning_content', expected: undefined,
      },
      { name: '仅空白不同也保留', content: [text('计划'), text(' ')], field: 'reasoning', expected: '计划 ' },
      { name: 'text 对象', content: text('计划'), field: 'reasoning_content', expected: undefined },
      { name: 'output_text 对象', content: { output_text: '计划' }, field: 'reasoning', expected: undefined },
      { name: 'content 字符串', content: { content: '计划' }, field: 'reasoning_content', expected: undefined },
      {
        name: 'parts 内的多层推理段不计入正文',
        content: { parts: [{ type: 'reasoning', text: '思' }, { content: ['计', { type: 'thinking', text: '考' }] }, nested] },
        field: 'reasoning', expected: undefined,
      },
      {
        name: 'content 数组按格式跳过嵌套推理段',
        content: { content: [nestedReasoning, '划'] },
        field: 'reasoning_content', expected: undefined,
      },
      {
        name: '去掉推理段后不同的正文逐字保留',
        content: { content: [text('回'), { type: 'thinking', text: '思' }, '答 '] },
        field: 'reasoning', expected: '回答 ',
      },
      {
        name: '按格式读取对象内的文本字段',
        content: format === 'openai-chat'
          ? { content: { parts: [{ reasoning_content: '计' }, { reasoning: '划' }] } }
          : { delta: { completion: '计划' } },
        field: 'reasoning_content', expected: undefined,
      },
    ])('$name', ({ content, field, expected }) => {
      const delta = { content, [field]: '计划' };
      const event = normalizeUpstreamStreamEvent({ choices: [{ delta }] }, createStreamTransformContext('test'), 'test', format);
      expect(event.contentDelta).toBe(expected);
      expect(event.reasoningDelta).toBe('计划');
    });

    it.each([
      { name: '分段数组', content: [text('<th')] },
      { name: '对象', content: { parts: ['<', text('th')] } },
    ])('$name 去重的标签前缀不影响下一分片的正文', ({ content }) => {
      const context = createStreamTransformContext('test');
      const send = (delta: object) => normalizeUpstreamStreamEvent({ choices: [{ delta }] }, context, 'test', format);
      expect(send({ content, reasoning_content: '<th' }))
        .toMatchObject({ contentDelta: undefined, reasoningDelta: '<th' });
      expect(send({ content: '回答' })).toMatchObject({ contentDelta: '回答', reasoningDelta: undefined });
    });
  });

  it('tracks split think tags across stream chunks', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      id: 'chatcmpl-split-think',
      model: 'gpt-test',
      choices: [{
        index: 0,
        delta: { role: 'assistant' },
        finish_reason: null,
      }],
    }, context, 'gpt-test')).toMatchObject({
      role: 'assistant',
    });

    const openingFragment = normalizeUpstreamStreamEvent({
      id: 'chatcmpl-split-think',
      model: 'gpt-test',
      choices: [{
        index: 0,
        delta: { content: '<thin' },
        finish_reason: null,
      }],
    }, context, 'gpt-test');
    expect(openingFragment.contentDelta).toBeUndefined();
    expect(openingFragment.reasoningDelta).toBeUndefined();

    expect(normalizeUpstreamStreamEvent({
      id: 'chatcmpl-split-think',
      model: 'gpt-test',
      choices: [{
        index: 0,
        delta: { content: 'k>plan ' },
        finish_reason: null,
      }],
    }, context, 'gpt-test')).toMatchObject({
      reasoningDelta: 'plan ',
    });

    expect(normalizeUpstreamStreamEvent({
      id: 'chatcmpl-split-think',
      model: 'gpt-test',
      choices: [{
        index: 0,
        delta: { content: 'quietly</th' },
        finish_reason: null,
      }],
    }, context, 'gpt-test')).toMatchObject({
      reasoningDelta: 'quietly',
    });

    expect(normalizeUpstreamStreamEvent({
      id: 'chatcmpl-split-think',
      model: 'gpt-test',
      choices: [{
        index: 0,
        delta: { content: 'ink>visible answer' },
        finish_reason: null,
      }],
    }, context, 'gpt-test')).toMatchObject({
      contentDelta: 'visible answer',
    });
  });

  it.each([
    ['<th', '<th', ''],
    ['<think>计划</thi', '', '计划</thi'],
    ['<think>计划</think>回答', '回答', '计划'],
  ])('Responses 的累计快照只解析新文本 %s', (text, content, reasoning) => {
    const context = createStreamTransformContext('test');
    const item = { type: 'message', role: 'assistant', content: [{ type: 'output_text', text }] };
    const events = [
      ...text.split('').map((delta) => ({ type: 'response.output_text.delta', delta })),
      { type: 'response.output_text.done', text },
      { type: 'response.output_item.done', item },
      { type: 'response.completed', response: { status: 'completed', output: [item], output_text: text } },
    ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
    expect(events.map((event) => event.contentDelta).join('')).toBe(content);
    expect(events.map((event) => event.reasoningDelta).join('')).toBe(reasoning);
  });

  it.each([
    { type: 'response.incomplete', response: { status: 'incomplete' } },
    { type: 'response.failed' },
    { type: 'message_stop' },
    { type: 'message_delta', delta: { stop_reason: 'end_turn' } },
    { candidates: [{ finishReason: 'STOP' }] },
  ])('终止事件保留残缺标签，不改动已有结束信号 %#', (terminal) => {
    const context = createStreamTransformContext('test');
    normalizeUpstreamStreamEvent({ choices: [{ delta: { content: '<th' } }] }, context, 'test');
    const expected = normalizeUpstreamStreamEvent(terminal, createStreamTransformContext('test'), 'test');
    expect(normalizeUpstreamStreamEvent(terminal, context, 'test')).toEqual({ ...expected, contentDelta: '<th' });
  });

  describe.each([
    { name: 'Chat', stream: openAiChatStream },
    { name: 'Messages', stream: anthropicMessagesStream },
  ])('Responses 推理摘要转为 $name', ({ stream }) => {
    const id = { item_id: 'rs' };
    const index = { output_index: 0 };
    const delta = 'response.reasoning_summary_text.delta';
    const done = 'response.reasoning_summary_text.done';

    function summaries(frames: object[]) {
      const context = stream.createContext('test');
      const downstream = createClaudeDownstreamContext();
      const lines = frames.flatMap((frame) =>
        stream.serializeEvent(stream.normalizeEvent(frame, context, 'test'), context, downstream));
      return pullSseEventsWithDone(lines.join('')).events.map(({ data }) => {
        const event = JSON.parse(data);
        return event.choices?.[0].delta.reasoning_content ?? event.delta?.thinking;
      }).filter(Boolean);
    }

    it.each([[id, index], [index, id]])('配对时按到达顺序合并 ID 和下标的增量 %#', (first, second) => {
      expect(summaries([
        { type: delta, ...first, delta: 'No ' },
        { type: delta, ...second, delta: 'way' },
        { type: done, ...id, ...index, text: 'No way' },
      ])).toEqual(['No ', 'way']);
    });

    it('终帧配对时保留未绑定的摘要和输出项快照已补发的部分', () => {
      const item = { type: 'reasoning', summary: [{ type: 'summary_text', text: 'way' }] };
      expect(summaries([
        { type: delta, ...id, delta: 'N' },
        { type: done, ...id, text: 'No ' },
        { type: 'response.output_item.done', ...index, item },
        { type: 'response.completed', response: { output: [
          { ...item, id: 'rs', summary: [{ type: 'summary_text', text: 'No way!' }] },
        ] } },
      ])).toEqual(['N', 'o ', 'way', '!']);
    });

    it('相同前缀的不同推理项各自补差', () => {
      expect(summaries([
        { type: delta, ...id, delta: 'No' },
        { type: delta, ...index, delta: 'No' },
        { type: done, ...id, output_index: 1, text: 'No.' },
        { type: done, ...index, item_id: 'other', text: 'No?' },
      ])).toEqual(['No', 'No', '.', '?']);
    });
  });

  it('treats response.reasoning_summary_text.done as reasoning-only stream output', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.reasoning_summary_text.done',
      item_id: 'rs_1',
      output_index: 0,
      summary_index: 0,
      text: 'plan first',
    }, context, 'gpt-test')).toEqual({
      reasoningDelta: 'plan first',
    });
  });

  it('accumulates reasoning summary deltas before reconciling response.reasoning_summary_text.done', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.reasoning_summary_text.delta',
      item_id: 'rs_multi',
      output_index: 0,
      summary_index: 0,
      delta: 'plan ',
    }, context, 'gpt-test')).toEqual({
      reasoningDelta: 'plan ',
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.reasoning_summary_text.delta',
      item_id: 'rs_multi',
      output_index: 0,
      summary_index: 0,
      delta: 'first',
    }, context, 'gpt-test')).toEqual({
      reasoningDelta: 'first',
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.reasoning_summary_text.done',
      item_id: 'rs_multi',
      output_index: 0,
      summary_index: 0,
      text: 'plan first',
    }, context, 'gpt-test')).toEqual({});
  });

  it.each([
    { parts: ['plan first\n'] },
    { parts: ['plan ', 'first'] },
  ])('Responses 推理快照保留空白，不重复已输出的摘要 $parts', ({ parts }) => {
    const context = createStreamTransformContext('test');
    const summary = parts.map((text) => ({ type: 'summary_text', text }));
    const item = { type: 'reasoning', encrypted_content: 'signature', summary };
    const frames = [
      ...parts.flatMap((text, summary_index) => [
        { type: 'response.reasoning_summary_text.delta', summary_index, delta: text },
        { type: 'response.reasoning_summary_text.done', summary_index, text },
      ]),
      { type: 'response.output_item.done', item },
      { type: 'response.completed', response: { status: 'completed', output: [item] } },
    ];
    expect(frames.map((frame) => normalizeUpstreamStreamEvent(frame, context, 'test').reasoningDelta).filter(Boolean))
      .toEqual(parts);
  });

  it('preserves terminal-only native responses output item payloads in stream normalization', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'msg_1',
        type: 'message',
        role: 'assistant',
        status: 'completed',
        content: [{ type: 'output_text', text: 'hello' }],
      },
    }, context, 'gpt-test')).toEqual({
      role: 'assistant',
      contentDelta: 'hello',
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_item.done',
      output_index: 1,
      item: {
        id: 'fc_1',
        type: 'function_call',
        call_id: 'call_1',
        name: 'lookup',
        arguments: '{"q":"x"}',
        status: 'completed',
      },
    }, context, 'gpt-test')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_1',
        name: 'lookup',
        argumentsDelta: '{"q":"x"}',
      }],
    });
  });

  it('emits an assistant starter chunk for tool-first responses streams', () => {
    const context = createStreamTransformContext('gpt-test');
    const claudeContext = createClaudeDownstreamContext();

    const startEvent = normalizeUpstreamStreamEvent({
      type: 'response.created',
      response: {
        id: 'resp_tool_start',
        model: 'gpt-test',
        created_at: 1706000000,
        status: 'in_progress',
        output: [],
      },
    }, context, 'gpt-test');

    const payload = parseOpenAiSsePayload(
      serializeNormalizedStreamEvent('openai', startEvent, context, claudeContext),
    );

    expect(payload).toMatchObject({
      id: 'resp_tool_start',
      model: 'gpt-test',
      choices: [{
        index: 0,
        delta: {
          role: 'assistant',
          content: '',
        },
        finish_reason: null,
      }],
    });
  });

  it('keeps responses tool-call indices stable when response.completed replays mixed output arrays', () => {
    const context = createStreamTransformContext('gpt-test');
    const claudeContext = createClaudeDownstreamContext();

    const streamingDelta = normalizeUpstreamStreamEvent({
      type: 'response.function_call_arguments.delta',
      output_index: 1,
      call_id: 'call_1',
      name: 'lookup',
      delta: '{"q":"x"}',
    }, context, 'gpt-test');

    expect(streamingDelta).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_1',
        name: 'lookup',
        argumentsDelta: '{"q":"x"}',
      }],
    });
    expect(serializeNormalizedStreamEvent('openai', streamingDelta, context, claudeContext)).toHaveLength(1);

    expect(normalizeUpstreamStreamEvent({
      type: 'response.completed',
      response: {
        id: 'resp_3',
        model: 'gpt-test',
        status: 'completed',
        output: [
          {
            id: 'msg_1',
            type: 'message',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: 'working on it' }],
          },
          {
            id: 'fc_1',
            type: 'function_call',
            call_id: 'call_1',
            name: 'lookup',
            arguments: '{"q":"x"}',
            status: 'completed',
          },
        ],
      },
    }, context, 'gpt-test')).toEqual({
      role: 'assistant',
      contentDelta: 'working on it',
      finishReason: 'tool_calls',
      done: true,
    });
  });

  it('keeps terminal tool-only responses completions marked as tool_calls after earlier streamed deltas', () => {
    const context = createStreamTransformContext('gpt-test');
    const claudeContext = createClaudeDownstreamContext();

    const toolStarted = normalizeUpstreamStreamEvent({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'fc_1',
        type: 'function_call',
        call_id: 'call_tool_only',
        name: 'lookup',
      },
    }, context, 'gpt-test');
    serializeNormalizedStreamEvent('openai', toolStarted, context, claudeContext);

    const toolArgs = normalizeUpstreamStreamEvent({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      call_id: 'call_tool_only',
      delta: '{"q":"x"}',
    }, context, 'gpt-test');
    serializeNormalizedStreamEvent('openai', toolArgs, context, claudeContext);

    expect(normalizeUpstreamStreamEvent({
      type: 'response.completed',
      response: {
        id: 'resp_tool_only',
        model: 'gpt-test',
        status: 'completed',
        usage: { input_tokens: 3, output_tokens: 2, total_tokens: 5 },
      },
    }, context, 'gpt-test')).toEqual({
      finishReason: 'tool_calls',
      done: true,
    });
  });

  it('keeps terminal tool-only responses completions marked as tool_calls before serialization side effects', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'fc_pre_serialization',
        type: 'function_call',
        call_id: 'call_pre_serialization',
        name: 'lookup',
      },
    }, context, 'gpt-test')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_pre_serialization',
        name: 'lookup',
      }],
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      call_id: 'call_pre_serialization',
      delta: '{"q":"x"}',
    }, context, 'gpt-test')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_pre_serialization',
        argumentsDelta: '{"q":"x"}',
      }],
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.completed',
      response: {
        id: 'resp_pre_serialization',
        model: 'gpt-test',
        status: 'completed',
        usage: { input_tokens: 3, output_tokens: 2, total_tokens: 5 },
      },
    }, context, 'gpt-test')).toEqual({
      finishReason: 'tool_calls',
      done: true,
    });
  });

  describe.each(['incomplete', 'completed'])('response.%s 终帧补差', (status) => {
    const message = (text: string) => ({ type: 'message', content: [{ type: 'output_text', text }] });
    it.each([
      { chunks: ['A', 'B'], response: { output_text: 'AB' }, expected: 'AB' },
      { chunks: ['A', 'B'], response: { output_text: 'ABC' }, expected: 'ABC' },
      { chunks: ['A', 'B'], response: { output: [message('A!'), message('B?')], output_text: 'A!B?' }, expected: 'AB!?' },
      { chunks: [], response: { output_text: 'only-terminal' }, expected: 'only-terminal' },
    ])('只交付一次正文 $expected', ({ chunks, response, expected }) => {
      const context = createStreamTransformContext('test');
      const events = [
        ...chunks.map((delta, output_index) => ({ type: 'response.output_text.delta', output_index, delta })),
        { type: 'response.' + status, response: {
          status, ...response, ...(status === 'incomplete' && { incomplete_details: { reason: 'max_output_tokens' } }),
        } },
      ].map((payload) => normalizeUpstreamStreamEvent(payload, context, 'test'));
      expect(events.map((event) => event.contentDelta).join('')).toBe(expected);
      expect(events.at(-1)).toMatchObject({ done: true, finishReason: status === 'incomplete' ? 'length' : 'stop' });
    });
  });

  it('maps response.incomplete to stop unless the incomplete reason is max_output_tokens', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.incomplete',
      response: {
        id: 'resp_incomplete_stop',
        status: 'incomplete',
      },
    }, context, 'gpt-test')).toEqual({
      finishReason: 'stop',
      done: true,
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.incomplete',
      response: {
        id: 'resp_incomplete_length',
        status: 'incomplete',
        incomplete_details: {
          reason: 'max_output_tokens',
        },
      },
    }, context, 'gpt-test')).toEqual({
      finishReason: 'length',
      done: true,
    });
  });

  it('maps response.failed to an error finish reason', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.failed',
      response: {
        id: 'resp_failed',
        status: 'failed',
      },
    }, context, 'gpt-test')).toEqual({
      finishReason: 'error',
      done: true,
    });
  });

  it('does not backfill historical tool identity into later arguments-only deltas', () => {
    const context = createStreamTransformContext('gpt-test');
    const claudeContext = createClaudeDownstreamContext();

    const started = normalizeUpstreamStreamEvent({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'fc_identity',
        type: 'function_call',
        call_id: 'call_identity',
        name: 'lookup',
      },
    }, context, 'gpt-test');
    serializeNormalizedStreamEvent('openai', started, context, claudeContext);

    const argumentDelta = normalizeUpstreamStreamEvent({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      call_id: 'call_identity',
      delta: '{"q":"x"}',
    }, context, 'gpt-test');

    const payload = parseOpenAiSsePayload(
      serializeNormalizedStreamEvent('openai', argumentDelta, context, claudeContext),
    );

    expect(payload).toMatchObject({
      choices: [{
        index: 0,
        delta: {
          tool_calls: [{
            index: 0,
            function: {
              arguments: '{"q":"x"}',
            },
          }],
        },
        finish_reason: null,
      }],
    });
    expect(payload).not.toHaveProperty('choices.0.delta.tool_calls.0.id');
    expect(payload).not.toHaveProperty('choices.0.delta.tool_calls.0.type');
    expect(payload).not.toHaveProperty('choices.0.delta.tool_calls.0.function.name');
  });

  it.each([
    [0, 0], [0, undefined], [undefined, 0], [undefined, undefined],
  ])('单次工具调用先给匿名增量再补 ID 时仍归属同一个调用（下标 %s → %s）', (first, last) => {
    const context = createStreamTransformContext('gpt-test');
    const claudeContext = createClaudeDownstreamContext();

    const argumentDelta = normalizeUpstreamStreamEvent({
      type: 'response.function_call_arguments.delta',
      output_index: first,
      delta: '{"q":"x"}',
    }, context, 'gpt-test');

    expect(argumentDelta).toEqual({
      toolCallDeltas: [{
        index: 0,
        argumentsDelta: '{"q":"x"}',
      }],
    });
    serializeNormalizedStreamEvent('openai', argumentDelta, context, claudeContext);

    const started = normalizeUpstreamStreamEvent({
      type: 'response.output_item.done',
      output_index: last,
      item: {
        id: 'fc_late_identity',
        type: 'function_call',
        call_id: 'call_late_identity',
        name: 'lookup',
        arguments: '{"q":"x"}',
      },
    }, context, 'gpt-test');

    const payload = parseOpenAiSsePayload(
      serializeNormalizedStreamEvent('openai', started, context, claudeContext),
    );

    expect(payload).toMatchObject({
      choices: [{
        index: 0,
        delta: {
          tool_calls: [{
            index: 0,
            id: 'call_late_identity',
            type: 'function',
            function: {
              name: 'lookup',
            },
          }],
        },
        finish_reason: null,
      }],
    });
    expect(context.toolCalls[0]).toEqual({
      id: 'call_late_identity',
      name: 'lookup',
      arguments: '{"q":"x"}',
    });
  });

  it('preserves terminal response.completed payload output when it carries the only final content', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.completed',
      response: {
        id: 'resp_1',
        status: 'completed',
        output: [
          {
            id: 'msg_1',
            type: 'message',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: 'hello' }],
          },
        ],
      },
    }, context, 'gpt-test')).toEqual({
      role: 'assistant',
      contentDelta: 'hello',
      finishReason: 'stop',
      done: true,
    });
  });

  it('preserves streamed trailing whitespace when reconciling response.completed content', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_text.delta',
      output_index: 0,
      item_id: 'msg_ws_space',
      delta: 'hello ',
    }, context, 'gpt-test')).toEqual({
      contentDelta: 'hello ',
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.completed',
      response: {
        id: 'resp_space_1',
        status: 'completed',
        output: [
          {
            id: 'msg_ws_space',
            type: 'message',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: 'hello world' }],
          },
        ],
      },
    }, context, 'gpt-test')).toEqual({
      role: 'assistant',
      contentDelta: 'world',
      finishReason: 'stop',
      done: true,
    });
  });

  it('preserves terminal response.completed custom tool metadata in stream normalization', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.completed',
      response: {
        id: 'resp_2',
        model: 'gpt-test',
        status: 'completed',
        output: [
          {
            id: 'ct_1',
            type: 'custom_tool_call',
            call_id: 'call_custom_1',
            name: 'Shell',
            input: '{"command":"pwd"}',
          },
        ],
      },
    }, context, 'gpt-test')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_custom_1',
        name: 'Shell',
        argumentsDelta: '{"command":"pwd"}',
      }],
      finishReason: 'tool_calls',
      done: true,
    });
  });

  it.each([{ input: '' }, { arguments: '{}' }])('Responses 自定义工具声明 %j 不会提前交付占位参数', (fields) => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        id: 'ct_1',
        type: 'custom_tool_call',
        call_id: 'call_custom',
        name: 'MyTool',
        ...fields,
      },
    }, context, 'gpt-test')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_custom',
        name: 'MyTool',
      }],
    });

    expect(normalizeUpstreamStreamEvent({
      type: 'response.custom_tool_call_input.done',
      output_index: 0,
      item_id: 'ct_1',
      call_id: 'call_custom',
      name: 'MyTool',
      input: '{"path":"README.md"}',
    }, context, 'gpt-test')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_custom',
        name: 'MyTool',
        argumentsDelta: '{"path":"README.md"}',
      }],
    });
  });

  it('maps final Responses payload statuses to sub2api-like chat finish reasons', () => {
    expect(normalizeUpstreamFinalResponse({
      id: 'resp_final_stop',
      object: 'response',
      status: 'incomplete',
      output: [],
    }, 'gpt-test')).toMatchObject({
      finishReason: 'stop',
    });

    expect(normalizeUpstreamFinalResponse({
      id: 'resp_final_length',
      object: 'response',
      status: 'incomplete',
      incomplete_details: {
        reason: 'max_output_tokens',
      },
      output: [],
    }, 'gpt-test')).toMatchObject({
      finishReason: 'length',
    });

    expect(normalizeUpstreamFinalResponse({
      id: 'resp_final_failed',
      object: 'response',
      status: 'failed',
      output: [],
    }, 'gpt-test')).toMatchObject({
      finishReason: 'stop',
    });
  });
});

describe('convertClaudeRequestToOpenAiBody', () => {
  it('keeps Claude tool_result content structured when a tool produces image blocks', () => {
    const payload = {
      model: 'gpt-test',
      messages: [
        {
          role: 'assistant',
          content: [
            {
              type: 'tool_use',
              id: 'call-image',
              name: 'ImageTool',
              input: { query: 'cat' },
            },
          ],
        },
        {
          role: 'user',
          content: [
            {
              type: 'tool_result',
              tool_use_id: 'call-image',
              content: [
                { type: 'text', text: 'found 1' },
                {
                  type: 'image',
                  source: {
                    type: 'url',
                    url: 'https://example.com/cat.png',
                    media_type: 'image/png',
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const { messages } = convertClaudeRequestToOpenAiBody(payload);
    const toolMessage = messages.find((message) => message.role === 'tool');
    expect(toolMessage).toBeTruthy();
    expect(Array.isArray(toolMessage?.content)).toBe(true);
    expect(toolMessage?.content).toContainEqual(expect.objectContaining({ type: 'image_url' }));
  });
});

describe('chat format normalization and serialization', () => {
  it('parses SSE events and keeps the trailing partial block', () => {
    const pulled = pullSseEventsWithDone([
      'event: message',
      'data: {"id":"1"}',
      '',
      'data: [DONE]',
      '',
      'data: {"partial":true}',
    ].join('\n'));

    expect(pulled.events).toEqual([
      { event: 'message', data: '{"id":"1"}' },
      { event: '', data: '[DONE]' },
    ]);
    expect(pulled.rest).toBe('data: {"partial":true}');
  });

  it('normalizes responses payloads with tool calls', () => {
    expect(normalizeUpstreamFinalResponse({
      object: 'response',
      id: 'resp_1',
      model: 'gpt-test',
      created: 123,
      output: [
        {
          type: 'message',
          content: [{ type: 'output_text', text: 'hello' }],
        },
        {
          type: 'function_call',
          call_id: 'call_1',
          name: 'lookup',
          arguments: '{"q":"x"}',
        },
      ],
      status: 'completed',
    }, 'fallback-model')).toEqual({
      id: 'resp_1',
      model: 'gpt-test',
      created: 123,
      content: 'hello',
      reasoningContent: '',
      finishReason: 'tool_calls',
      toolCalls: [{
        id: 'call_1',
        name: 'lookup',
        arguments: '{"q":"x"}',
      }],
    });
  });

  it('normalizes custom tool calls from responses payloads through the existing tool-call shape', () => {
    expect(normalizeUpstreamFinalResponse({
      object: 'response',
      id: 'resp_custom_tool_1',
      model: 'gpt-test',
      created: 123,
      output: [
        {
          type: 'custom_tool_call',
          call_id: 'call_custom',
          name: 'MyTool',
          input: '{"path":"README.md"}',
        },
      ],
      status: 'completed',
    }, 'fallback-model')).toEqual({
      id: 'resp_custom_tool_1',
      model: 'gpt-test',
      created: 123,
      content: '',
      reasoningContent: '',
      finishReason: 'tool_calls',
      toolCalls: [{
        id: 'call_custom',
        name: 'MyTool',
        arguments: '{"path":"README.md"}',
      }],
    });
  });

  it('unwraps terminal response.completed envelopes when normalizing final responses', () => {
    expect(normalizeUpstreamFinalResponse({
      type: 'response.completed',
      response: {
        id: 'resp_terminal_1',
        model: 'gpt-test',
        created_at: 123,
        status: 'completed',
        output: [
          {
            type: 'message',
            content: [{ type: 'output_text', text: 'hello' }],
          },
          {
            type: 'custom_tool_call',
            call_id: 'call_custom_1',
            name: 'Shell',
            input: '{"command":"pwd"}',
          },
        ],
      },
    }, 'fallback-model')).toEqual({
      id: 'resp_terminal_1',
      model: 'gpt-test',
      created: 123,
      content: 'hello',
      reasoningContent: '',
      finishReason: 'tool_calls',
      toolCalls: [{
        id: 'call_custom_1',
        name: 'Shell',
        arguments: '{"command":"pwd"}',
      }],
    });
  });

  it('unwraps terminal response.incomplete envelopes when normalizing final responses', () => {
    expect(normalizeUpstreamFinalResponse({
      type: 'response.incomplete',
      response: {
        id: 'resp_terminal_2',
        model: 'gpt-test',
        created: 456,
        incomplete_details: {
          reason: 'max_output_tokens',
        },
        output: [
          {
            type: 'message',
            content: [{ type: 'output_text', text: 'partial answer' }],
          },
        ],
      },
    }, 'fallback-model')).toEqual({
      id: 'resp_terminal_2',
      model: 'gpt-test',
      created: 456,
      content: 'partial answer',
      reasoningContent: '',
      finishReason: 'length',
      toolCalls: [],
    });
  });

  it('preserves responses reasoning summaries and encrypted reasoning signatures in final normalization', () => {
    expect(normalizeUpstreamFinalResponse({
      object: 'response',
      id: 'resp_reasoning_1',
      model: 'gpt-test',
      created_at: 456,
      output: [
        {
          type: 'reasoning',
          summary: [{ type: 'summary_text', text: 'plan quietly' }],
          encrypted_content: 'enc-1',
        },
        {
          type: 'message',
          content: [{ type: 'output_text', text: 'hello' }],
        },
      ],
      status: 'completed',
    }, 'fallback-model')).toEqual({
      id: 'resp_reasoning_1',
      model: 'gpt-test',
      created: 456,
      content: 'hello',
      reasoningContent: 'plan quietly',
      reasoningSignature: 'enc-1',
      finishReason: 'stop',
      toolCalls: [],
    });
  });

  it('normalizes responses payloads with reasoning summaries and encrypted signatures', () => {
    expect(normalizeUpstreamFinalResponse({
      object: 'response',
      id: 'resp_reasoning_1',
      model: 'gpt-test',
      created: 123,
      output: [
        {
          type: 'reasoning',
          encrypted_content: 'enc_1',
          summary: [
            { type: 'summary_text', text: 'plan quietly' },
          ],
        },
      ],
      status: 'completed',
    }, 'fallback-model')).toEqual({
      id: 'resp_reasoning_1',
      model: 'gpt-test',
      created: 123,
      content: '',
      reasoningContent: 'plan quietly',
      reasoningSignature: 'enc_1',
      finishReason: 'stop',
      toolCalls: [],
    });
  });

  it('normalizes terminal-only responses output_item.done message content into visible stream content', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'msg_1',
        type: 'message',
        role: 'assistant',
        status: 'completed',
        content: [{ type: 'output_text', text: 'hello' }],
      },
    }, context, 'fallback-model')).toEqual({
      role: 'assistant',
      contentDelta: 'hello',
    });
  });

  it('normalizes terminal-only responses output_item.done tool metadata into tool deltas', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'fc_1',
        type: 'function_call',
        call_id: 'call_1',
        name: 'Glob',
        arguments: '{"pattern":"README*"}',
        status: 'completed',
      },
    }, context, 'fallback-model')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_1',
        name: 'Glob',
        argumentsDelta: '{"pattern":"README*"}',
      }],
    });
  });

  it('normalizes terminal-only custom tool responses into tool deltas and final tool calls', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        id: 'ct_1',
        type: 'custom_tool_call',
        call_id: 'call_custom_1',
        name: 'MyTool',
        input: '{"foo":"bar"}',
        status: 'completed',
      },
    }, context, 'fallback-model')).toEqual({
      toolCallDeltas: [{
        index: 0,
        id: 'call_custom_1',
        name: 'MyTool',
        argumentsDelta: '{"foo":"bar"}',
      }],
    });

    expect(normalizeUpstreamFinalResponse({
      object: 'response',
      id: 'resp_custom_tool_1',
      model: 'gpt-test',
      created: 321,
      output: [
        {
          id: 'ct_1',
          type: 'custom_tool_call',
          call_id: 'call_custom_1',
          name: 'MyTool',
          input: '{"foo":"bar"}',
        },
      ],
      status: 'completed',
    }, 'fallback-model')).toEqual({
      id: 'resp_custom_tool_1',
      model: 'gpt-test',
      created: 321,
      content: '',
      reasoningContent: '',
      finishReason: 'tool_calls',
      toolCalls: [{
        id: 'call_custom_1',
        name: 'MyTool',
        arguments: '{"foo":"bar"}',
      }],
    });
  });

  it('normalizes terminal-only responses output payloads carried on response.completed', () => {
    const context = createStreamTransformContext('gpt-test');

    expect(normalizeUpstreamStreamEvent({
      type: 'response.completed',
      response: {
        id: 'resp_done_only',
        model: 'gpt-test',
        status: 'completed',
        output: [
          {
            id: 'msg_1',
            type: 'message',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: 'hello' }],
          },
        ],
      },
    }, context, 'fallback-model')).toMatchObject({
      contentDelta: 'hello',
      finishReason: 'stop',
      done: true,
    });
  });

  it('maps claude tools, tool choice, metadata, and reasoning when parsing downstream requests', () => {
    const result = parseDownstreamChatRequest({
      model: 'gpt-5',
      stream: true,
      metadata: { user_id: 'user-1' },
      thinking: {
        type: 'enabled',
        budget_tokens: 2048,
      },
      output_config: {
        effort: 'high',
      },
      tools: [{
        name: 'Glob',
        description: 'Search files',
        input_schema: {
          type: 'object',
          properties: {
            pattern: { type: 'string' },
          },
          required: ['pattern'],
        },
      }],
      tool_choice: {
        type: 'tool',
        name: 'Glob',
      },
      messages: [{
        role: 'user',
        content: 'hello',
      }],
    }, 'claude');

    expect(result.error).toBeUndefined();
    expect(result.value?.upstreamBody).toMatchObject({
      model: 'gpt-5',
      stream: true,
      metadata: { user_id: 'user-1' },
      reasoning_effort: 'high',
      reasoning_budget: 2048,
      tools: [{
        type: 'function',
        function: {
          name: 'Glob',
          description: 'Search files',
          parameters: {
            type: 'object',
            properties: {
              pattern: { type: 'string' },
            },
            required: ['pattern'],
          },
        },
      }],
      tool_choice: {
        type: 'function',
        function: {
          name: 'Glob',
        },
      },
    });
  });

  it('keeps claude thinking in reasoning_content and emits tool results before follow-up user text', () => {
    const result = parseDownstreamChatRequest({
      model: 'gpt-5',
      max_tokens: 256,
      messages: [
        {
          role: 'assistant',
          content: [
            { type: 'thinking', thinking: 'plan quietly' },
            {
              type: 'tool_use',
              id: 'toolu_abc',
              name: 'Glob',
              input: { pattern: 'README*' },
            },
          ],
        },
        {
          role: 'user',
          content: [
            {
              type: 'tool_result',
              tool_use_id: 'toolu_abc',
              content: [{ type: 'text', text: '{"matches":1}' }],
            },
            { type: 'text', text: 'continue' },
          ],
        },
      ],
    }, 'claude');

    expect(result.error).toBeUndefined();
    expect(result.value?.upstreamBody.messages).toEqual([
      {
        role: 'assistant',
        content: '',
        reasoning_content: 'plan quietly',
        tool_calls: [{
          id: 'toolu_abc',
          type: 'function',
          function: {
            name: 'Glob',
            arguments: '{"pattern":"README*"}',
          },
        }],
      },
      {
        role: 'tool',
        tool_call_id: 'toolu_abc',
        content: '{"matches":1}',
      },
      {
        role: 'user',
        content: 'continue',
      },
    ]);
  });

  it('serializes normalized final responses for claude', () => {
    const normalized = {
      id: 'chatcmpl-1',
      model: 'claude-test',
      created: 456,
      content: 'done',
      reasoningContent: 'thinking',
      reasoningSignature: 'metapi:anthropic-signature:sig-1',
      redactedReasoningContent: 'ciphertext',
      finishReason: 'tool_calls',
      toolCalls: [{ id: 'tool_1', name: 'lookup', arguments: '{"q":"x"}' }],
    } as NormalizedFinalResponse & {
      reasoningSignature: string;
      redactedReasoningContent: string;
    };

    expect(serializeFinalResponse('claude', normalized, {
      promptTokens: 10,
      completionTokens: 5,
      totalTokens: 15,
    })).toEqual({
      id: 'msg_chatcmpl-1',
      type: 'message',
      role: 'assistant',
      model: 'claude-test',
      content: [
        { type: 'thinking', thinking: 'thinking', signature: 'sig-1' },
        { type: 'redacted_thinking', data: 'ciphertext' },
        { type: 'text', text: 'done' },
        { type: 'tool_use', id: 'tool_1', name: 'lookup', input: { q: 'x' } },
      ],
      stop_reason: 'tool_use',
      stop_sequence: null,
      usage: {
        input_tokens: 10,
        output_tokens: 5,
      },
    });
  });

  it('Gemini 原生帧转为 Chat 增量时保留完整标签，交给同一个流解析', () => {
    const frame = (text: string) => ({ candidates: [{ content: { parts: [{ text }] } }] });
    const context = createStreamTransformContext('test');
    const events = ['<think>', '计划', '</think>答案'].map((text) => {
      const { content } = normalizeGeminiCandidate(frame(text), 'test', 'chunk');
      return normalizeUpstreamStreamEvent({ choices: [{ delta: { content } }] }, context, 'test');
    });
    expect(events.map((event) => event.reasoningDelta).join('')).toBe('计划');
    expect(events.map((event) => event.contentDelta).join('')).toBe('答案');
    expect(normalizeUpstreamFinalResponse(frame('<think>计划</think>'), 'test', 'raw'))
      .toMatchObject({ content: '', reasoningContent: '计划' });
  });

  it('normalizes Gemini native function calls as OpenAI tool calls', () => {
    const normalized = normalizeUpstreamFinalResponse({
      responseId: 'resp-gemini-tool-1',
      modelVersion: 'gemini-3.5-flash',
      candidates: [{
        index: 0,
        finishReason: 'STOP',
        content: {
          role: 'model',
          parts: [{
            functionCall: {
              id: 'call_read',
              name: 'read',
              args: { path: '/tmp/example.txt' },
            },
            thoughtSignature: 'sig-tool',
          }],
        },
      }],
    }, 'fallback-model');

    expect(normalized.toolCalls).toEqual([{
      id: 'call_read',
      name: 'read',
      arguments: '{"path":"/tmp/example.txt"}',
    }]);
    expect(normalized.content).toBe('');
    expect(normalized.finishReason).toBe('tool_calls');

    expect(serializeFinalResponse('openai', normalized, {
      promptTokens: 4,
      completionTokens: 6,
      totalTokens: 10,
    })).toMatchObject({
      choices: [{
        message: {
          role: 'assistant',
          content: '',
          tool_calls: [{
            id: 'call_read',
            type: 'function',
            function: {
              name: 'read',
              arguments: '{"path":"/tmp/example.txt"}',
            },
          }],
        },
        finish_reason: 'tool_calls',
      }],
    });
  });

  it('同一份 Gemini 整包转 Messages 时保留正文位置，转 Chat 时只合并正文', () => {
    const call = { id: 'lookup', name: 'read', args: { word: 'test' } };
    const normalized = normalizeUpstreamFinalResponse({ candidates: [{ content: { parts: [
      { text: 'before' }, { functionCall: call }, { text: 'after' },
    ] } }] }, 'test');
    const usage = { promptTokens: 1, completionTokens: 1, totalTokens: 2 };
    expect(serializeFinalResponse('claude', normalized, usage).content).toEqual([
      { type: 'text', text: 'before' }, { type: 'tool_use', id: call.id, name: call.name, input: call.args },
      { type: 'text', text: 'after' },
    ]);
    expect(serializeFinalResponse('openai', normalized, usage).choices).toMatchObject([
      { message: { content: 'beforeafter', tool_calls: [{ id: call.id, function: { arguments: JSON.stringify(call.args) } }] } },
    ]);
  });

  it('serializes provider-tagged reasoning signatures for openai-compatible downstreams', () => {
    const normalized = {
      id: 'chatcmpl-2',
      model: 'gpt-test',
      created: 789,
      content: 'final',
      reasoningContent: 'deliberation',
      reasoningSignature: 'metapi:openai-encrypted-reasoning:enc-1',
      finishReason: 'stop',
      toolCalls: [],
    } as NormalizedFinalResponse & { reasoningSignature: string };

    expect(serializeFinalResponse('openai', normalized, {
      promptTokens: 3,
      completionTokens: 5,
      totalTokens: 8,
    })).toMatchObject({
      choices: [{
        message: {
          role: 'assistant',
          content: 'final',
          reasoning_content: 'deliberation',
          reasoning_signature: 'metapi:openai-encrypted-reasoning:enc-1',
        },
      }],
    });
  });

  it('normalizes known stop reasons', () => {
    expect(normalizeStopReason('max_output_tokens')).toBe('length');
    expect(normalizeStopReason('tool_use')).toBe('tool_calls');
    expect(normalizeStopReason('completed')).toBe('stop');
    expect(normalizeStopReason('mystery')).toBeNull();
  });
});
