import { describe, expect, it } from 'vitest';
import {
  createStreamTransformContext, normalizeUpstreamFinalResponse, normalizeUpstreamStreamEvent, orderedStreamEvents,
} from './chatFormatsCore.js';

describe('Responses 正文、拒答和推理快照', () => {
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
});
