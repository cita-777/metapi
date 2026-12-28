import { describe, expect, it, vi } from 'vitest';

import { createChatProxyStreamSession } from './proxyStream.js';
import { config } from '../../../config.js';
import { withConfig } from '../../../test-fixtures/withConfig.js';

const namedFrame = (type: string, payload: Record<string, unknown>) => (
  `event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`
);
const frame = (type: string, payload: Record<string, unknown>) => namedFrame(type, { type, ...payload });

async function streamToClaude(sse: string, successfulUpstreamPath: string) {
  const writes: string[] = [];
  const session = createChatProxyStreamSession({
    downstreamFormat: 'claude',
    modelName: 'claude-test',
    successfulUpstreamPath,
    writeLines: (lines) => writes.push(...lines),
    writeRaw: (chunk) => writes.push(chunk),
  });
  const result = await session.run(new Response(sse).body!.getReader(), { end() {} });
  return { result, text: writes.join('') };
}

describe('createChatProxyStreamSession with a Claude downstream', () => {
  it.each(['eof', 'failure'])('交错工具在 %s 中断时保留已发片段和心跳，不伪造完整工具块', async (mode) => {
    const { result, text } = await streamToClaude([
      ...[0, 1].map((index) => frame('response.output_item.added', {
        output_index: index,
        item: { type: 'function_call', id: 'fc_' + index, call_id: 'call_' + index, name: 'Skill', arguments: '' },
      })),
      frame('response.function_call_arguments.delta', { output_index: 0, item_id: 'fc_0', delta: '{"skill":' }),
      frame('response.function_call_arguments.delta', { output_index: 1, item_id: 'fc_1', delta: '{"skill":"later"}' }),
      frame('ping', {}),
      mode === 'failure' ? frame('response.failed', { response: { error: { message: 'interrupted' } } }) : '',
    ].join(''), '/v1/responses');
    expect(text).toContain('input_json_delta');
    expect(text).toContain(frame('ping', {}));
    expect(text).not.toMatch(/call_1|later|content_block_stop|message_delta|message_stop/);
    if (mode === 'failure') {
      expect(result).toEqual({ status: 'failed', errorMessage: 'interrupted' });
      expect(text).toContain('event: error');
    }
  });

  it('保留原生 Anthropic 工具块的显式索引、增量、用量和结束事件', async () => {
    const sse = [
      frame('message_start', { message: { id: 'msg_test', type: 'message', role: 'assistant', content: [] } }),
      frame('content_block_start', { index: 2, content_block: { type: 'tool_use', id: 'toolu_1', name: 'Skill', input: {} } }),
      frame('content_block_delta', { index: 2, delta: { type: 'input_json_delta', partial_json: '{ "skill": "demo" }' } }),
      frame('content_block_stop', { index: 2 }),
      frame('message_delta', { delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 42 } }),
      frame('message_stop', {}),
    ].join('');
    expect((await streamToClaude(sse, '/v1/messages')).text).toBe(sse);
  });

  it('ends with an Anthropic error event when a Responses upstream fails mid-stream', async () => {
    const { result, text } = await streamToClaude([
      frame('response.created', { response: { id: 'resp_1', model: 'upstream', status: 'in_progress', output: [] } }),
      frame('response.output_text.delta', { item_id: 'msg_1', output_index: 0, content_index: 0, delta: 'partial' }),
      frame('response.failed', { response: { id: 'resp_1', status: 'failed', error: { message: 'upstream broke' } } }),
    ].join(''), '/v1/responses');

    expect(result).toEqual({ status: 'failed', errorMessage: 'upstream broke' });
    expect(text).toContain('partial');
    expect(text.trimEnd().split('\n\n').at(-1)).toBe(
      'event: error\ndata: {"type":"error","error":{"type":"api_error","message":"upstream broke"}}',
    );
    expect(text).not.toContain('message_stop');
  });

  it('passes a native Anthropic error event through and reports the stream as failed', async () => {
    const { result, text } = await streamToClaude([
      frame('message_start', {
        message: { id: 'msg_1', type: 'message', role: 'assistant', model: 'upstream', content: [], usage: { input_tokens: 3, output_tokens: 0 } },
      }),
      frame('content_block_start', { index: 0, content_block: { type: 'text', text: '' } }),
      frame('content_block_delta', { index: 0, delta: { type: 'text_delta', text: 'partial' } }),
      frame('error', { error: { type: 'overloaded_error', message: 'upstream overloaded' } }),
    ].join(''), '/v1/messages');

    expect(result).toEqual({ status: 'failed', errorMessage: 'upstream overloaded' });
    expect(text).toContain('partial');
    expect(text).toMatch(/event: error\ndata: .*"overloaded_error"/);
    expect(text).not.toContain('message_stop');
  });
});

it('ends a Chat stream once on an untyped error envelope, before any trailing data', async () => {
  const writes: string[] = [];
  const session = createChatProxyStreamSession({
    downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
    writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
  });
  const input = [
    'data: {"choices":[{"index":0,"delta":{"content":"partial"}}]}',
    'data: {"error":{"message":"upstream busy"}}',
    'data: {"choices":[{"index":0,"delta":{"content":"late"}}]}',
    'data: [DONE]',
  ].join('\n\n') + '\n\n';
  const result = await session.run(new Response(input).body!.getReader(), { end() {} });
  expect(result).toEqual({ status: 'failed', errorMessage: 'upstream busy' });
  expect(writes.join('')).toContain('partial');
  expect(writes.join('')).not.toContain('late');
  expect(writes.slice(-2)[0]).toContain('"finish_reason":"error"');
  expect(writes.filter((line) => line.includes('[DONE]'))).toHaveLength(1);
});

it('preserves failed status when cascading another Metapi emitting finish_reason: error', async () => {
  const writes: string[] = [];
  const session = createChatProxyStreamSession({
    downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
    writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
  });
  const input = [
    'data: {"choices":[{"index":0,"delta":{"content":"partial"}}]}',
    'data: {"choices":[{"index":0,"delta":{},"finish_reason":"error"}]}',
    'data: [DONE]',
  ].join('\n\n') + '\n\n';
  const result = await session.run(new Response(input).body!.getReader(), { end() {} });
  expect(result.status).toBe('failed');
  expect(writes.join('')).toContain('partial');
  expect(writes.join('')).toContain('"finish_reason":"error"');
});

const chatFrame = (delta: Record<string, unknown>, finish_reason: string | null = null) => (
  `data: ${JSON.stringify({ choices: [{ index: 0, delta, finish_reason }] })}\n\n`
);
const tool = (index: number, args: string) => ({
  index, id: 'call_' + index, type: 'function', function: { name: 'Run', arguments: args },
});

function readBlocks(text: string) {
  const blocks: Array<{ kind: string; value: string; signature: string }> = [];
  let active: number | undefined;
  for (const line of text.split('\n')) {
    if (!line.startsWith('data: ')) continue;
    const { type, index, delta, content_block: start } = JSON.parse(line.slice(6));
    if (type === 'content_block_start') {
      expect(active).toBeUndefined();
      expect(index).toBe(blocks.length);
      active = index;
      blocks.push({ kind: start.id ?? start.type, value: start.data ?? '', signature: '' });
    } else if (type === 'content_block_delta') {
      expect(index).toBe(active);
      blocks[index].value += delta.partial_json ?? delta.thinking ?? delta.text ?? '';
      blocks[index].signature += delta.signature ?? '';
    } else if (type === 'content_block_stop') {
      expect(index).toBe(active);
      active = undefined;
    } else if (type === 'message_stop') {
      expect(active).toBeUndefined();
    }
  }
  return blocks;
}

function nativeBlock(index: number, content_block: Record<string, unknown>, deltas: Record<string, unknown>[] = []) {
  return [
    frame('content_block_start', { index, content_block }),
    ...deltas.map((delta) => frame('content_block_delta', { index, delta })),
    frame('content_block_stop', { index }),
  ].join('');
}

describe('Messages 流结束判定', () => {
  const text = chatFrame({ content: 'partial' });
  const done = 'data: [DONE]\n\n';
  const finish = chatFrame({}, 'stop');
  const messageDelta = namedFrame('message_delta', { delta: { stop_reason: 'end_turn' } });
  const responseText = frame('response.output_text.delta', { delta: 'partial' });

  it.each([
    ['/v1/messages', frame('message_start', { message: {} }) + messageDelta],
    ['/v1/messages', messageDelta + done],
    ['/v1/chat/completions', text],
    ['/v1/chat/completions', text + messageDelta],
    ['/v1/responses', responseText + done],
    ['/v1/responses', responseText + frame('response.output_text.done', { text: 'partial' })],
  ])('缺少正常结束帧时保留前缀并记失败 %s %#', async (path, prefix) => {
    const { result, text: output } = await streamToClaude(prefix, path);
    expect(result).toEqual({ status: 'failed', errorMessage: expect.stringMatching(/stream closed before/i) });
    expect(output).not.toContain('event: message_stop');
    if (prefix.includes('partial')) expect(output).toContain('partial');
  });

  it.each([
    ['/v1/messages', messageDelta + namedFrame('message_stop', {})],
    ['/v1/chat/completions', text + finish],
    ['/v1/chat/completions', text + finish + done],
    ['/v1/responses', responseText + frame('response.completed', { response: { status: 'completed' } })],
    ['/v1/responses', responseText + namedFrame('response.completed', { response: {} })],
  ])('按上游结束帧完成一次 %s %#', async (path, sse) => {
    const { result, text: output } = await streamToClaude(sse, path);
    expect(result).toEqual({ status: 'completed', errorMessage: null });
    expect(output.match(/event: message_stop/g)).toHaveLength(1);
  });

  it('兼容 Chat 只给 DONE 的结算，不合成工具和消息结束原因', async () => {
    const { result, text: output } = await streamToClaude(text + done, '/v1/chat/completions');
    expect(result.status).toBe('completed');
    expect(output).not.toMatch(/message_delta|message_stop/);
  });

  it.each([
    frame('response.incomplete', { response: { status: 'incomplete' } }),
    frame('response.completed', { response: { status: 'incomplete' } }),
    namedFrame('response.failed', { response: { error: { message: 'failed' } } }),
  ])('未完成的 Responses 不可宣告消息完成 %#', async (end) => {
    const { result, text: output } = await streamToClaude(responseText + end, '/v1/responses');
    expect(result.status).toBe('failed');
    expect(output).not.toMatch(/message_delta|message_stop/);
  });

  it('终帧携带明确错误时优先保留错误，不发送成功标记', async () => {
    const { result, text: output } = await streamToClaude(
      frame('message_stop', { error: { message: 'failed at stop' } }), '/v1/messages',
    );
    expect(result).toEqual({ status: 'failed', errorMessage: 'failed at stop' });
    expect(output).toContain('event: error');
    expect(output).not.toContain('event: message_stop');
  });

  it('事件名已标明错误时不把非 JSON 错误正文当作正常内容', async () => {
    const { result, text: output } = await streamToClaude(
      frame('message_start', { message: {} }) + 'event: error\ndata: unavailable\n\n' + frame('message_stop', {}),
      '/v1/messages',
    );
    expect(result.status).toBe('failed');
    expect(output).toContain('event: error');
    expect(output).not.toMatch(/content_block_delta|message_stop/);
  });

  it('Chat 只有 DONE 时也不能让占位的原生工具被记成成功', async () => {
    const unfinished = frame('content_block_start', {
      index: 7, content_block: { type: 'tool_use', id: 'empty', name: 'Run', input: {} },
    });
    const { result, text: output } = await streamToClaude(text + unfinished + done, '/v1/chat/completions');
    expect(result.status).toBe('failed');
    expect(output).not.toContain(frame('content_block_stop', { index: 1 }));
    expect(output).not.toContain('event: message_stop');
  });

  it('Chat 单独的 DONE 不会使残缺的参数变完整', async () => {
    const { result, text: output } = await streamToClaude(
      chatFrame({ tool_calls: [tool(0, '{"a":')] }) + done, '/v1/chat/completions',
    );
    expect(result.status).toBe('failed');
    expect(output).not.toMatch(/content_block_stop|message_stop/);
  });

  const usage = { choices: [], usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 } };
  const usageFrame = 'data: ' + JSON.stringify(usage) + '\n\n';
  function collectTail() {
    const writes: string[] = [];
    const parsed: unknown[] = [];
    const session = createChatProxyStreamSession({
      downstreamFormat: 'claude', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
      onParsedPayload: (payload) => parsed.push(payload),
      writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
    });
    const stopped = Promise.withResolvers<void>();
    const end = vi.fn(stopped.resolve);
    const cancel = vi.fn();
    let source!: ReadableStreamDefaultController<Uint8Array>;
    const reader = new ReadableStream<Uint8Array>({ start(controller) { source = controller; }, cancel }).getReader();
    const run = session.run(reader, { end });
    const send = (data: string) => source.enqueue(new TextEncoder().encode(data));
    return { run, reader, writes, parsed, send, end, cancel, source, stopped: stopped.promise };
  }

  it.each([true, false])('Chat 先结束消息，再收首个用量帧，合帧 %s', async (batched) => {
    const { run, writes, parsed, send, end, cancel, stopped } = collectTail();
    const tail = usageFrame + usageFrame + done;
    if (batched) send(text + finish + tail);
    else {
      send(text + finish);
      await stopped;
      expect(writes.join('')).toContain('event: message_stop');
      send(tail.slice(0, 10));
      send(tail.slice(10));
    }
    expect(await run).toEqual({ status: 'completed', errorMessage: null });
    expect(parsed.slice(2)).toEqual([usage]);
    expect(writes.join('').match(/event: message_stop/g)).toHaveLength(1);
    expect(writes.join('')).not.toContain('prompt_tokens');
    expect(end).toHaveBeenCalledOnce();
    expect(cancel).toHaveBeenCalledOnce();
  });

  it.each([
    { counts: {}, reported: false },
    { counts: { input_tokens_details: {} }, reported: false },
    { counts: { total_tokens: null, latency_ms: 1 }, reported: false },
    { counts: { input_tokens: 0, output_tokens: 0, total_tokens: 0 }, reported: true },
    { counts: { input_tokens_details: { cached_tokens: 0 } }, reported: true },
    { counts: { candidatesTokenCount: 1 }, reported: true },
  ])('结束帧用量 $counts 仅在没有计数时继续接收迟到用量', async ({ counts, reported }) => {
    const { run, parsed, send, writes } = collectTail();
    const terminal = { choices: [{ delta: {}, finish_reason: 'stop' }], usage: counts };
    send(text + 'data: ' + JSON.stringify(terminal) + '\n\n'
      + frame('ping', {}) + chatFrame({ content: 'late' }) + usageFrame);
    expect((await run).status).toBe('completed');
    expect(parsed.slice(1)).toEqual(reported ? [terminal] : [terminal, usage]);
    expect(writes.join('')).not.toMatch(/late|ping/);
  });

  it('尾部读取没有随取消返回时也按时释放锁并完成结算', async () => {
    vi.useFakeTimers();
    try {
      const stalled = Promise.withResolvers<{ done: boolean }>();
      const releaseLock = vi.fn();
      const cancel = vi.fn(async () => {});
      const end = vi.fn();
      const result = vi.fn();
      const session = createChatProxyStreamSession({
        downstreamFormat: 'claude', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
        writeLines() {}, writeRaw() {},
      });
      const read = vi.fn().mockResolvedValueOnce({ done: false, value: new TextEncoder().encode(text + finish) })
        .mockReturnValue(stalled.promise);
      const run = session.run({ read, cancel, releaseLock }, { end }).then(result);
      await vi.advanceTimersByTimeAsync(500);
      expect(result).toHaveBeenCalledWith({ status: 'completed', errorMessage: null });
      expect(cancel).toHaveBeenCalledOnce();
      expect(releaseLock).toHaveBeenCalledOnce();
      expect(end).toHaveBeenCalledOnce();
      stalled.resolve({ done: true });
      await run;
    } finally {
      vi.useRealTimers();
    }
  });

  it.each(['error', 'read', 'done', 'timeout'])('等待尾部用量遇到 %s 不改成功，也不重复关闭', async (mode) => {
    vi.useFakeTimers();
    try {
      const { run, reader, writes, parsed, send, end, cancel, source } = collectTail();
      send(text + finish);
      await vi.advanceTimersByTimeAsync(0);
      expect(writes.join('')).toContain('event: message_stop');
      expect(cancel).not.toHaveBeenCalled();
      if (mode === 'read') source.error(new Error('late read error'));
      if (mode === 'error') send(frame('error', { error: { message: 'late error' } }) + usageFrame);
      if (mode === 'done') send(done + usageFrame);
      if (mode === 'timeout') await vi.advanceTimersByTimeAsync(500);
      expect(await run).toEqual({ status: 'completed', errorMessage: null });
      expect(parsed).toHaveLength(2);
      expect(writes.join('')).not.toContain('late');
      expect(end).toHaveBeenCalledOnce();
      if (mode !== 'read') expect(cancel).toHaveBeenCalledOnce();
      await expect(reader.read()).rejects.toThrow(TypeError);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('Chat 与原生 Messages 内容块混合', () => {
  const serverTool = { type: 'server_tool_use', id: 'srv_1', name: 'web_search', input: {} };
  const toolDeltas = ['{"query":', '"demo"}'].map((partial_json) => ({ type: 'input_json_delta', partial_json }));
  const searchResult = {
    type: 'web_search_tool_result', tool_use_id: serverTool.id,
    content: [{ type: 'web_search_result', title: 'demo', encrypted_content: 'opaque' }],
  };
  const finish = chatFrame({}, 'stop');

  it.each([
    { type: 'text', order: ['call_0', 'call_1', 'text'] },
    { type: 'thinking', order: ['call_0', 'thinking', 'call_1'] },
  ])('已收全的等待调用与原生 $type 块按优先级整块交付', async ({ type, order }) => {
    const block = { type, [type]: '' };
    const deltas = ['one', 'two'].map((part) => ({ type: type + '_delta', [type]: part }));
    const { text } = await streamToClaude([
      chatFrame({ tool_calls: [tool(0, '{"a":'), tool(1, '{}')] }),
      nativeBlock(7, block, deltas), chatFrame({ tool_calls: [tool(0, '1}')] }), finish,
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text).map((b) => b.kind)).toEqual(order);
    expect(text).toContain(nativeBlock(order.indexOf(type), block, deltas));
  });

  it('等待调用收全时不拆开已经开始的原生正文', async () => {
    const content_block = { type: 'text', text: '' };
    const delta = { type: 'text_delta', text: 'demo' };
    const { text } = await streamToClaude([
      chatFrame({ tool_calls: [tool(0, '{"a":'), tool(1, '{')] }),
      frame('content_block_start', { index: 8, content_block }),
      chatFrame({ tool_calls: [tool(0, '1}')] }), chatFrame({ tool_calls: [tool(1, '}')] }),
      frame('content_block_delta', { index: 8, delta }), frame('content_block_stop', { index: 8 }), finish,
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text).map((b) => b.kind)).toEqual(['call_0', 'text', 'call_1']);
    expect(text).toContain(nativeBlock(1, content_block, [delta]));
  });

  it.each([
    { block: { type: 'text', text: '' }, deltas: [{ type: 'text_delta', text: 'body' }] },
    { block: { type: 'thinking', thinking: '' }, deltas: [{ type: 'thinking_delta', thinking: 'plan' }] },
    { block: serverTool, deltas: toolDeltas },
    { block: serverTool, deltas: [{ type: 'input_json_delta', partial_json: '{}' }] },
    { block: { type: 'mcp_tool_use', id: 'from_start', name: 'Run', input: { value: 1 } }, deltas: [] },
  ])('正常结束时补齐原生 $block.type 的 stop，按序交付尾部内容', async ({ block, deltas }) => {
    const { text } = await streamToClaude([
      chatFrame({ content: 'before' }), frame('content_block_start', { index: 7, content_block: block }),
      ...deltas.map((delta) => frame('content_block_delta', { index: 7, delta })),
      chatFrame({ content: 'after' }), finish,
    ].join(''), '/v1/chat/completions');
    expect(text).toContain(nativeBlock(1, block, deltas));
    expect(readBlocks(text).map((b) => b.value)).toEqual(['before', expect.any(String), 'after']);
    expect(text.match(/event: message_stop/g)).toHaveLength(1);
    expect(text.lastIndexOf('event: content_block_stop')).toBeLessThan(text.indexOf('event: message_delta'));
  });

  it.each([false, true])('原生工具只有占位输入时，缺少停止帧不宣告完成，混合流 %s', async (mixed) => {
    const prefix = mixed ? chatFrame({ content: 'before' }) : frame('message_start', { message: {} });
    const block = { type: 'tool_use', id: 'empty', name: 'Run', input: {} };
    const start = frame('content_block_start', { index: 7, content_block: block });
    const end = mixed ? finish : frame('message_stop', {});
    const path = mixed ? '/v1/chat/completions' : '/v1/messages';
    const { result, text } = await streamToClaude(prefix + start + end, path);
    expect(text).toContain('empty');
    expect(text).not.toContain(frame('content_block_stop', { index: mixed ? 1 : 7 }));
    expect(text).not.toMatch(/message_delta|message_stop/);
    expect(result).toEqual({ status: 'failed', errorMessage: expect.stringMatching(/incomplete.*tool/i) });
    const explicit = await streamToClaude(prefix + nativeBlock(7, block) + end, path);
    expect(explicit.text).toContain(nativeBlock(mixed ? 1 : 7, block));
    expect(explicit.text).toContain('event: message_stop');
    expect(explicit.result.status).toBe('completed');
  });

  it('原生工具缺少初始输入且只发空分片时不补停止帧', async () => {
    const { text } = await streamToClaude([
      chatFrame({ content: 'before' }),
      frame('content_block_start', { index: 0, content_block: { type: 'tool_use', id: 'missing', name: 'Run' } }),
      frame('content_block_delta', { index: 0, delta: { type: 'input_json_delta', partial_json: '' } }), finish,
    ].join(''), '/v1/chat/completions');
    expect(text).not.toContain(frame('content_block_stop', { index: 1 }));
    expect(text).not.toMatch(/message_delta|message_stop/);
  });

  it.each(['原生', '转换'])('正常结束时不把残缺的%s工具输入标为可执行', async (source) => {
    const partial_json = '{"nested":{}';
    const { text } = await streamToClaude([
      chatFrame({ content: 'before' }),
      source === '原生' ? frame('content_block_start', { index: 7, content_block: serverTool })
        + frame('content_block_delta', { index: 7, delta: { type: 'input_json_delta', partial_json } })
        : chatFrame({ tool_calls: [tool(0, partial_json)] }),
      chatFrame({ content: 'after' }), finish,
    ].join(''), '/v1/chat/completions');
    expect(text).not.toContain(frame('content_block_stop', { index: 1 }));
    expect(text).not.toMatch(/message_delta|message_stop/);
    expect(readBlocks(text).map((b) => b.value)).toEqual(['before', partial_json]);
  });

  it('正常结束依次补齐多个原生块，工具和尾部正文都在消息结束前交付', async () => {
    const { text } = await streamToClaude([
      chatFrame({ content: 'before' }),
      frame('content_block_start', { index: 4, content_block: { type: 'thinking', thinking: 'plan' } }),
      frame('content_block_start', { index: 6, content_block: { type: 'text', text: 'body' } }),
      chatFrame({ tool_calls: [tool(0, '{}')], content: 'after' }), namedFrame('message_stop', {}),
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text).map((b) => b.kind)).toEqual(['text', 'thinking', 'text', 'call_0', 'text']);
    expect(text.match(/event: content_block_stop/g)).toHaveLength(5);
    expect(text).toMatch(/after.*event: message_delta.*event: message_stop/s);
  });

  it.each(['max_tokens', 'stop_sequence', 'pause_turn', undefined])(
    '转换后只用事件名的结束帧保留停止原因 %s，消息只结束一次', async (reason) => {
      const sse = [
        chatFrame({ content: 'before' }),
        reason ? namedFrame('message_delta', { delta: { stop_reason: reason } }) : '',
        namedFrame('message_stop', {}),
      ].join('');
      const { text } = await streamToClaude(sse, '/v1/chat/completions');
      expect(text.match(/event: message_stop/g)).toHaveLength(1);
      expect(text.match(/event: message_delta/g)).toHaveLength(1);
      expect(text).toContain('"stop_reason":"' + (reason ?? 'end_turn') + '"');
      expect(readBlocks(text).map((b) => b.value)).toEqual(['before']);
    },
  );

  it.each([false, true])('中断时跳过未打开的原生工具，只有参数收全才交付尾部内容 %s', async (complete) => {
    const { text } = await streamToClaude([
      chatFrame({ tool_calls: [tool(0, '{')] }),
      frame('content_block_start', { index: 0, content_block: serverTool }),
      ...toolDeltas.slice(0, complete ? 2 : 1).map((delta) => frame('content_block_delta', { index: 0, delta })),
      chatFrame({ content: 'after' }), chatFrame({ tool_calls: [tool(0, '}')] }, 'error'),
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text).map((b) => b.value)).toEqual(complete ? ['{}', 'after'] : ['{}']);
    expect(text).not.toMatch(/server_tool_use|message_delta|message_stop/);
  });

  it('保留服务端工具及结果，只重排索引，不占用后续 Chat 调用的槽位', async () => {
    const { text } = await streamToClaude([
      chatFrame({ reasoning_content: 'plan' }),
      nativeBlock(0, serverTool, toolDeltas),
      nativeBlock(7, searchResult),
      chatFrame({ tool_calls: [tool(0, '{"a":1}')] }),
      finish,
    ].join(''), '/v1/chat/completions');
    expect(text).toContain(nativeBlock(1, serverTool, toolDeltas) + nativeBlock(2, searchResult));
    expect(readBlocks(text).map((b) => b.kind)).toEqual(['thinking', 'srv_1', 'web_search_tool_result', 'call_0']);
    expect(text).not.toMatch(/toolu_0|tool_0/);
  });

  it.each([
    { block: { type: 'text', text: 'initial', citations: [] }, deltas: [
      { type: 'text_delta', text: ' more' },
      { type: 'citations_delta', citation: { type: 'char_location', cited_text: 'initial', start_char_index: 0, end_char_index: 7 } },
    ] },
    { block: { type: 'thinking', thinking: 'initial', signature: 'first' }, deltas: [
      { type: 'thinking_delta', thinking: ' next' }, { type: 'signature_delta', signature: 'second' },
    ] },
    { block: { type: 'redacted_thinking', data: 'opaque', metadata: { version: 2 } }, deltas: [] },
    { block: { type: 'tool_use', id: 'tool_a', name: 'Skill', input: { skill: 'demo' } }, deltas: [] },
    { block: { type: 'mcp_tool_use', id: 'tool_b', name: 'Run', server_name: 'demo', input: {} }, deltas: toolDeltas },
    { block: { type: 'mcp_tool_result', tool_use_id: 'tool_b', content: [{ type: 'text', text: 'ok' }] }, deltas: [] },
    { block: { type: 'extension', data: { key: 1 } }, deltas: [{ type: 'extension_delta', extra: [1, 2] }] },
  ])('原生 $block.type 保留初始内容和全部增量', async ({ block, deltas }) => {
    const { text } = await streamToClaude([
      chatFrame({ content: 'before' }), nativeBlock(8, block, deltas), chatFrame({ content: 'after' }), finish,
    ].join(''), '/v1/chat/completions');
    expect(text).toContain(nativeBlock(1, block, deltas));
    expect(readBlocks(text).map((b) => b.kind)).toEqual(['text', 'id' in block ? block.id : block.type, 'text']);
  });

  it('原生工具的输入与同索引的未完成 Chat 调用相互独立', async () => {
    const { text } = await streamToClaude([
      chatFrame({ tool_calls: [tool(0, '{"a":')] }),
      nativeBlock(0, serverTool, toolDeltas),
      chatFrame({ tool_calls: [tool(0, '1}')] }),
      finish,
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text).map((b) => [b.kind, b.value])).toEqual([
      ['call_0', '{"a":1}'], ['srv_1', '{"query":"demo"}'],
    ]);
    expect(text).toContain(nativeBlock(1, serverTool, toolDeltas));
  });

  it('原生块尚未停止时插入的正文排在整个块之后', async () => {
    const { text } = await streamToClaude([
      chatFrame({ content: 'before' }),
      frame('content_block_start', { index: 0, content_block: serverTool }),
      frame('content_block_delta', { index: 0, delta: toolDeltas[0] }),
      chatFrame({ content: 'after' }),
      frame('content_block_delta', { index: 0, delta: toolDeltas[1] }),
      frame('content_block_stop', { index: 0 }),
      finish,
    ].join(''), '/v1/chat/completions');
    expect(text).toContain(nativeBlock(1, serverTool, toolDeltas));
    expect(readBlocks(text).map((b) => b.value)).toEqual(['before', '{"query":"demo"}', 'after']);
  });

  it.each([
    { block: serverTool, delta: toolDeltas[0] },
    { block: { type: 'text', text: '' }, delta: { type: 'text_delta', text: 'body' } },
    { block: { type: 'thinking', thinking: '' }, delta: { type: 'thinking_delta', thinking: 'plan' } },
  ])('原生 $block.type 被打断时不补 stop，也不启动后面的调用', async ({ block, delta }) => {
    const { text } = await streamToClaude([
      chatFrame({ content: 'before' }),
      frame('content_block_start', { index: 0, content_block: block }),
      frame('content_block_delta', { index: 0, delta }),
      chatFrame({ content: 'after', tool_calls: [tool(0, '{}')] }),
      namedFrame('error', { error: { message: 'interrupted' } }),
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text).map((b) => b.kind)).toEqual(['text', 'id' in block ? block.id : block.type]);
    expect(text).not.toContain(frame('content_block_stop', { index: 1 }));
    expect(text).toContain('event: error');
    expect(text).not.toContain('message_stop');
  });

  it('仅用 SSE 事件名标识的块保留原始字段和分片', async () => {
    const block = (index: number) => [
      ['content_block_start', { index, content_block: serverTool }],
      ['content_block_delta', { index, delta: { type: 'input_json_delta', partial_json: '{}' } }],
      ['content_block_stop', { index }],
    ].map(([name, data]) => `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`).join('');
    const { text } = await streamToClaude(
      chatFrame({ content: 'before' }) + block(4) + finish, '/v1/chat/completions',
    );
    expect(text).toContain(block(1));
  });

  it('兼容上游的纯文本帧开启有序转换后，原生结果块也要重排索引', async () => {
    const { text } = await streamToClaude(
      'data: before\n\n' + nativeBlock(0, searchResult) + finish, '/v1/chat/completions',
    );
    expect(text).toContain(nativeBlock(1, searchResult));
  });

  it.each([frame, namedFrame])('混合流的独立签名增量仍归入已打开的 Chat 思考块 %#', async (serialize) => {
    const { text } = await streamToClaude([
      chatFrame({ reasoning_content: 'plan' }),
      serialize('content_block_delta', { index: 0, delta: { type: 'signature_delta', signature: 'sig' } }),
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text)).toEqual([{ kind: 'thinking', value: 'plan', signature: 'sig' }]);
  });

  it('纯原生的 event-only 消息和心跳保持逐字节一致', async () => {
    const sse = [
      namedFrame('message_start', { message: { id: 'msg_stream', content: [] } }),
      namedFrame('ping', {}), namedFrame('message_delta', { delta: { stop_reason: 'end_turn' } }),
      namedFrame('message_stop', {}),
    ].join('');
    expect((await streamToClaude(sse, '/v1/messages')).text).toBe(sse);
  });

  it('纯原生的服务端工具、工具结果和引用保持逐字节一致', async () => {
    const sse = [
      frame('message_start', { message: { id: 'msg_native', role: 'assistant', content: [] } }),
      nativeBlock(3, serverTool, toolDeltas), nativeBlock(4, searchResult),
      nativeBlock(5, { type: 'text', text: 'result' }, [{ type: 'citations_delta', citation: { cited_text: 'demo' } }]),
      frame('message_delta', { delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 12 } }),
      frame('message_stop', {}),
    ].join('');
    expect((await streamToClaude(sse, '/v1/messages')).text).toBe(sse);
  });
});

describe('工具参数与独立内容交错', () => {
  const parts = ['{"a":', '1', '}'];
  const finish = chatFrame({}, 'tool_calls');
  const contents = [
    { kind: 'thinking', frames: chatFrame({ reasoning_content: 'one' }) + chatFrame({ reasoning_content: 'two' }) },
    { kind: 'text', frames: chatFrame({ content: 'one' }) + chatFrame({ content: 'two' }) },
    { kind: 'signature', frames: chatFrame({ reasoning_signature: 'one' }) + chatFrame({ reasoning_signature: 'two' }) },
    { kind: 'redacted_thinking', frames: frame('content_block_start', {
      index: 1, content_block: { type: 'redacted_thinking', data: 'onetwo' },
    }) + frame('content_block_stop', { index: 1 }) },
  ];

  describe.each(contents)('$kind', ({ kind, frames }) => {
    it.each([1, 2, 3].flatMap((position) => [false, true].flatMap((parallel) => [false, true].map((abort) => ({
      position, parallel, abort,
    })))))('第 $position 片后插入，双调用 $parallel，提前断流 $abort', async ({ position, parallel, abort }) => {
      const chunks = parts.map((part, i) => chatFrame({ tool_calls: [
        tool(0, part), ...(parallel && i === 0 ? [tool(1, '{"b":2}')] : []),
      ] }));
      const { text } = await streamToClaude([
        ...chunks.slice(0, position), frames, ...abort ? [] : [...chunks.slice(position), finish],
      ].join(''), '/v1/chat/completions');
      const blocks = readBlocks(text);
      const tools = blocks.filter((b) => b.kind.startsWith('call_')).map((b) => [b.kind, b.value]);
      expect(tools).toEqual([
        ['call_0', parts.slice(0, abort ? position : parts.length).join('')],
        ...(parallel && (!abort || position === parts.length) ? [['call_1', '{"b":2}']] : []),
      ]);
      const interruptedTool = abort && position < parts.length;
      if (interruptedTool) expect(text).not.toContain('content_block_stop');
      expect(blocks.filter((b) => !b.kind.startsWith('call_'))).toEqual(interruptedTool ? [] : [
        kind === 'signature' ? { kind: 'thinking', value: '', signature: 'onetwo' }
          : { kind, value: 'onetwo', signature: '' },
      ]);
      expect(text.match(/event: message_stop/g) ?? []).toHaveLength(abort ? 0 : 1);
      expect(text.includes('event: message_delta')).toBe(!abort);
    });
  });

  it('合帧与任意拆分参数得到相同的内容块', async () => {
    const raw = '{"a":{"text":"\\\"}中文"}}';
    const mixed = { reasoning_content: 'plan', reasoning_signature: 'sig', content: 'body' };
    const expected = [
      { kind: 'call_0', value: raw, signature: '' },
      { kind: 'thinking', value: 'plan', signature: 'sig' },
      { kind: 'text', value: 'body', signature: '' },
    ];
    for (let cut = 1; cut <= raw.length; cut++) {
      for (const merged of [true, false]) {
        const { text } = await streamToClaude([
          chatFrame({ tool_calls: [tool(0, raw.slice(0, cut))] }),
          ...(merged ? [] : Object.entries(mixed).map(([k, v]) => chatFrame({ [k]: v }))),
          chatFrame({ ...merged ? mixed : {}, tool_calls: [tool(0, raw.slice(cut))] }),
          finish,
        ].join(''), '/v1/chat/completions');
        expect(readBlocks(text)).toEqual(expected);
      }
    }
  });

  it.each([
    frame('error', { error: { message: 'interrupted' } }),
    frame('response.failed', { response: { error: { message: 'interrupted' } } }),
    chatFrame({}, 'error'),
  ])('错误结束时不关闭残缺的工具，也不越过它输出内容 %#', async (failure) => {
    const { text, result } = await streamToClaude([
      chatFrame({ tool_calls: [tool(0, parts[0])] }),
      chatFrame({ reasoning_content: 'plan', reasoning_signature: 'sig' }),
      chatFrame({ content: 'body' }), failure,
    ].join(''), '/v1/chat/completions');
    expect(result.status).toBe('failed');
    expect(text).not.toMatch(/content_block_stop|message_delta|message_stop/);
    expect(readBlocks(text)).toEqual([{ kind: 'call_0', value: parts[0], signature: '' }]);
  });

  it.each(['', frame('error', { error: { message: 'interrupted' } }), 'data: [DONE]\n\n'])(
    '中断时完整的函数调用关闭一次，不补消息结束帧 %#', async (end) => {
      const { text } = await streamToClaude(chatFrame({ tool_calls: [tool(0, '{"a":1}')] }) + end, '/v1/chat/completions');
      expect(text.match(/event: content_block_stop/g)).toHaveLength(1);
      expect(text).not.toMatch(/message_delta|message_stop/);
      if (end.includes('event: error')) expect(text.indexOf('content_block_stop')).toBeLessThan(text.indexOf('event: error'));
    },
  );

  it('错误帧补齐参数后先关闭调用，再交付排队的思考、签名和正文', async () => {
    const { text } = await streamToClaude([
      chatFrame({ tool_calls: [tool(0, parts[0]), tool(1, '{}')] }),
      chatFrame({ reasoning_content: 'plan', reasoning_signature: 'sig' }),
      chatFrame({ content: 'body' }),
      chatFrame({ tool_calls: [tool(0, '1}')] }, 'error'),
    ].join(''), '/v1/chat/completions');
    expect(readBlocks(text)).toEqual([
      { kind: 'call_0', value: '{"a":1}', signature: '' },
      { kind: 'thinking', value: 'plan', signature: 'sig' },
      { kind: 'text', value: 'body', signature: '' },
    ]);
    expect(text).not.toMatch(/message_delta|message_stop/);
  });

  it.each([
    { inputs: ['{"a":'], tail: [] },
    { inputs: ['{}', '{"a":'], tail: [] },
    { inputs: ['{}', '{}'], tail: ['plan', 'body'] },
  ])('同一错误帧未打开的调用逐项判断，残缺时不越过它交付思考和正文 %#', async ({ inputs, tail }) => {
    const { text, result } = await streamToClaude(chatFrame({
      tool_calls: inputs.map((args, i) => tool(i, args)), reasoning_content: 'plan', content: 'body',
    }, 'error'), '/v1/chat/completions');
    expect(result.status).toBe('failed');
    expect(readBlocks(text).map((b) => b.value)).toEqual(tail);
    expect(text).not.toMatch(/tool_use|message_delta|message_stop/);
  });

  it.each([true, false])('中断时 custom 输入必须有明确的完成事件才能关闭，已完成 $0', async (done) => {
    const item = { type: 'custom_tool_call', id: 'ct_0', call_id: 'call_0', name: 'Run', input: '' };
    const pos = { output_index: 0, item_id: item.id };
    const { text } = await streamToClaude([
      frame('response.output_item.added', { output_index: 0, item }),
      frame('response.custom_tool_call_input.delta', { ...pos, delta: '{"a":1}' }),
      frame('response.output_text.delta', { output_index: 1, delta: 'body' }),
      ...(done ? [frame('response.custom_tool_call_input.done', { ...pos, input: '{"a":1} tail' })] : []),
      frame('response.failed', { response: { error: { message: 'interrupted' } } }),
    ].join(''), '/v1/responses');
    expect(text.includes('content_block_stop')).toBe(done);
    expect(readBlocks(text).map((b) => b.value)).toEqual(done ? [JSON.stringify({ value: '{"a":1} tail' }), 'body'] : ['']);
    expect(text).not.toMatch(/message_delta|message_stop/);
  });

  it('中断时没有活动工具则交付已收到的思考签名', async () => {
    const { text } = await streamToClaude(chatFrame({ reasoning_content: 'plan', reasoning_signature: 'sig' }), '/v1/chat/completions');
    expect(readBlocks(text)).toEqual([{ kind: 'thinking', value: 'plan', signature: 'sig' }]);
    expect(text).not.toMatch(/content_block_stop|message_delta|message_stop/);
  });
});

it.each([false, true])('读取失败时只关闭完整的工具并保留读取异常，参数完整 %s', async (complete) => {
  const writes: string[] = [];
  const session = createChatProxyStreamSession({
    downstreamFormat: 'claude', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
    writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
  });
  const args = complete ? '{"a":1}' : '{"a":';
  const prefix = chatFrame({ tool_calls: [tool(0, args)] })
    + (complete ? '' : chatFrame({ content: 'body' }) + chatFrame({ reasoning_content: 'plan', reasoning_signature: 'sig' }));
  let sent = false;
  await expect(session.run({
    async read() {
      if (sent) throw new Error('read failed');
      sent = true;
      return { done: false, value: new TextEncoder().encode(prefix) };
    },
    async cancel() {},
    releaseLock() {},
  }, { end() { writes.push('end'); } })).rejects.toThrow('read failed');
  expect(writes.pop()).toBe('end');
  expect(writes.join('').includes('content_block_stop')).toBe(complete);
  expect(readBlocks(writes.join(''))).toEqual([{ kind: 'call_0', value: args, signature: '' }]);
  expect(writes.join('')).not.toMatch(/message_(delta|stop)/);
});

it('错误结束时不启动仍在思考之后等待的调用', async () => {
  const { text, result } = await streamToClaude([
    chatFrame({ tool_calls: [tool(0, '{"a":'), tool(1, '{"b":2}')] }),
    chatFrame({ reasoning_content: 'plan', tool_calls: [tool(0, '1}')] }),
    chatFrame({}, 'error'),
  ].join(''), '/v1/chat/completions');
  expect(result.status).toBe('failed');
  expect(readBlocks(text)).toEqual([
    { kind: 'call_0', value: '{"a":1}', signature: '' },
    { kind: 'thinking', value: 'plan', signature: '' },
  ]);
  expect(text).not.toContain('message_stop');
});

const streamUsage = { promptTokens: 3, completionTokens: 1, totalTokens: 4 };

async function replayChat(frames: unknown[], { done = true, path = '/v1/chat/completions' } = {}) {
  const writes: string[] = [];
  const session = createChatProxyStreamSession({
    downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: path,
    getStreamUsage: () => streamUsage,
    writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
  });
  const input = frames.map((frame) => `data: ${JSON.stringify(frame)}\n\n`).join('') + (done ? 'data: [DONE]\n\n' : '');
  const result = await session.run(new Response(input).body!.getReader(), { end() {} });
  return { result, output: writes.map((line) => line.includes('[DONE]') ? '[DONE]' : JSON.parse(line.slice(6))) };
}

describe('Chat 同协议流', () => {
  const usage = { prompt_tokens: 7, completion_tokens: 2, total_tokens: 9, provider_detail: { unit: 'tokens' } };

  it.each(['same', 'separate', 'EOF', 'DONE'])('逐个 choice 在结束前交付暂存文本，结束方式 %s', async (end) => {
    const pieces = ['<', '<th', '<think>plan</thi', 'plain</thi', '<think>open', 'x<th'];
    const choices = pieces.map((content, index) => ({
      index, delta: { content }, ...(end === 'same' ? { finish_reason: 'stop' } : {}),
    }));
    const frames: unknown[] = [{ choices, ...(end === 'same' ? { usage } : {}) }];
    if (end === 'separate') {
      frames.push({ choices: choices.map(({ index }) => ({ index, finish_reason: 'stop' })), usage });
    }
    const { output, result } = await replayChat(frames, { done: end !== 'EOF' });
    const complete = end === 'same' || end === 'separate';
    expect(result.status).toBe(complete ? 'completed' : 'failed');
    expect(output.filter((item) => item === '[DONE]')).toHaveLength(complete ? 1 : 0);
    expect(output.filter((item) => item.usage).map((item) => item.usage)).toEqual(
      end === 'same' || end === 'separate' ? [usage] : [],
    );
    for (const index of pieces.keys()) {
      const updates = output.flatMap((item) => item.choices ?? []).filter((choice) => choice.index === index);
      expect(updates.filter((choice) => choice.finish_reason)).toHaveLength(1);
      expect(updates.at(-1).finish_reason).toBe(complete ? 'stop' : 'error');
      expect(updates.map((choice) => choice.delta?.content).join('')).toBe(['<', '<th', '', 'plain</thi', '', 'x<th'][index]);
      expect(updates.map((choice) => choice.delta?.reasoning_content).join('')).toBe(['', '', 'plan</thi', '', 'open', ''][index]);
      if (index < 3) {
        expect(updates.at(-1).delta?.content || updates.at(-1).delta?.reasoning_content).toBeFalsy();
      }
    }
  });

  it('不同时间结束的 choice 不串用标签状态，已结束的尾部不重发', async () => {
    const { output } = await replayChat([
      { choices: [{ index: 1, delta: { content: 'x<' } }, { index: 0, delta: { content: '<think>y' } }] },
      { choices: [{ index: 0, delta: { content: 'z</thi' } }, { index: 1, delta: {}, finish_reason: 'length' }] },
      { choices: [{ index: 0, delta: { content: 'nk>text<th' } }] },
      { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
    ]);
    const updates = output.flatMap((item) => item.choices ?? []);
    const primary = updates.filter((item) => item.index === 0);
    expect(primary.map((item) => item.delta.content).join('')).toBe('text<th');
    expect(primary.map((item) => item.delta.reasoning_content).join('')).toBe('yz');
    expect(updates.filter((item) => item.index === 1)).toMatchObject([
      { delta: { content: 'x<' } }, { finish_reason: 'length' },
    ]);
    expect(updates.filter((item) => item.finish_reason).map((item) => item.index)).toEqual([1, 0]);
  });

  it('只有暂存字符时也先交还原文再报告中断', async () => {
    withConfig({ proxyEmptyContentFailEnabled: true });
    const { output, result } = await replayChat([{ choices: [{ index: 1, delta: { content: '<' } }] }], { done: false });
    expect(result.status).toBe('failed');
    expect(output.slice(-2)).toMatchObject([
      { choices: [{ index: 1, delta: { content: '<' } }] }, { choices: [{ index: 1, finish_reason: 'error' }] },
    ]);
  });

  it.each([
    { kind: 'refusal', fields: { refusal: 'declined' } },
    { kind: 'audio.data', fields: { audio: { data: 'AQI=' } } },
    { kind: 'audio.transcript', fields: { audio: { transcript: 'hello' } } },
  ])('整包回退保留仅含 $kind 的有效输出', ({ fields }) => {
    withConfig({ proxyEmptyContentFailEnabled: true });
    const writes: string[] = [];
    const session = createChatProxyStreamSession({
      downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
      writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
    });
    const message = { role: 'assistant', content: null, ...fields };
    const payload = { choices: [{ index: 2, message }] };
    expect(session.consumeUpstreamFinalPayload(payload, JSON.stringify(payload)).status).toBe('completed');
    expect(JSON.parse(writes[0].slice(6)).choices).toMatchObject([{ index: 2, delta: message }]);
    expect(writes.at(-1)?.trim()).toBe('data: [DONE]');
  });

  it.each([
    { refusal: 'declined' }, { audio: { data: 'AQI=' } }, { audio: { transcript: 'hello' } },
  ])('流式增量保留非文本输出并在后续结束块后正常结束 %#', async (fields) => {
    withConfig({ proxyEmptyContentFailEnabled: true });
    const { result, output } = await replayChat([
      { choices: [{ index: 2, delta: { content: null, ...fields } }] },
      { choices: [{ index: 2, delta: {}, finish_reason: 'stop' }] },
      { choices: [], usage },
    ]);
    expect(result.status).toBe('completed');
    expect(output).toMatchObject([
      { choices: [{ index: 2, delta: fields }] },
      { choices: [{ index: 2, finish_reason: 'stop' }] },
      { choices: [], usage }, '[DONE]',
    ]);
  });

  it('空拒答文本和音频元数据不能单独触发有效输出', async () => {
    withConfig({ proxyEmptyContentFailEnabled: true });
    const { result, output } = await replayChat([
      { choices: [{ delta: { refusal: ' ', audio: { id: 'a', data: '', transcript: ' ' } } }] },
      { choices: [], usage },
    ]);
    expect(result.status).toBe('failed');
    expect(output).toEqual([]);
  });

  it('用量尾块保留空 choices，不清空已经收到的结束原因', async () => {
    const tail = { id: 'x', choices: [], usage, vendor: 'last' };
    const { output } = await replayChat([
      { id: 'x', choices: [{ index: 0, delta: { content: 'ok' } }] },
      { id: 'x', choices: [{ index: 0, delta: {}, finish_reason: 'length' }] },
      tail,
    ]);
    expect(output).toMatchObject([
      { choices: [{ delta: { content: 'ok' } }] },
      { choices: [{ finish_reason: 'length' }] },
      tail,
      '[DONE]',
    ]);
    expect(output[2]).toEqual(tail);
  });

  it('逐块保留显式 null、扩展和结束块用量，缺省时不添加占位字段', async () => {
    const { output } = await replayChat([
      { choices: [{ delta: { content: null, reasoning: 'plan' } }], usage: null },
      { choices: [{ delta: { content: 'ok' } }], usage: { prompt_tokens: 7 } },
      { choices: [{ delta: {}, finish_reason: 'stop' }], usage },
      { choices: [], vendor: 'after' },
    ]);
    expect(output).toMatchObject([
      { choices: [{ delta: { content: null, reasoning_content: 'plan' } }], usage: null },
      { choices: [{ delta: { content: 'ok' } }], usage: { prompt_tokens: 7 } },
      { choices: [{ finish_reason: 'stop' }], usage },
      { choices: [], vendor: 'after' },
      '[DONE]',
    ]);
    expect(output[0].choices[0].delta).not.toHaveProperty('reasoning');
    expect(output[1].choices[0]).not.toHaveProperty('logprobs');
    expect(output[3]).not.toHaveProperty('usage');
  });

  it('只给尚未结束的 choice 报告中断，保留原来的 index', async () => {
    const { output } = await replayChat([
      { choices: [{ index: 3, delta: { content: 'a' }, finish_reason: 'stop' }, { index: 5, delta: { content: 'b' } }] },
      { choices: [], usage },
    ]);
    expect(output.slice(1)).toMatchObject([
      { choices: [], usage }, { choices: [{ index: 5, finish_reason: 'error' }] },
    ]);
  });

  it('仅有附加字段和用量时不提前发送响应', async () => {
    const previous = config.proxyEmptyContentFailEnabled;
    config.proxyEmptyContentFailEnabled = true;
    try {
      const { result, output } = await replayChat([
        { choices: [{ delta: { vendor: true }, logprobs: { content: [] } }] },
        { choices: [], usage },
      ]);
      expect(result.status).toBe('failed');
      expect(output).toEqual([]);
    } finally {
      config.proxyEmptyContentFailEnabled = previous;
    }
  });

  it('整包回退时不把只有用量的 JSON 字符串当作正文', () => {
    const previous = config.proxyEmptyContentFailEnabled;
    config.proxyEmptyContentFailEnabled = true;
    try {
      const writes: string[] = [];
      const session = createChatProxyStreamSession({
        downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
        writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
      });
      const payload = { choices: [], usage };
      expect(session.consumeUpstreamFinalPayload(payload, JSON.stringify(payload)).status).toBe('failed');
      expect(writes).toEqual([]);
    } finally {
      config.proxyEmptyContentFailEnabled = previous;
    }
  });
});

describe('转换为 Chat 的流式用量', () => {
  const messages = [
    { type: 'message_start', message: { usage: { input_tokens: 3 } } },
    { type: 'content_block_delta', delta: { type: 'text_delta', text: 'partial' } },
  ];
  const responses = [
    { type: 'response.created', response: { usage: { input_tokens: 3 } } },
    { type: 'response.output_text.delta', delta: 'partial' },
  ];
  const gemini = '/v1beta/models/test:streamGenerateContent';
  const geminiText = { candidates: [{ content: { parts: [{ text: 'partial' }] } }] };

  it('Gemini 终帧单独标明 FUNCTION_CALL 时保持工具调用结束原因', async () => {
    const { output } = await replayChat([
      { candidates: [{ content: { parts: [{ functionCall: { name: 'read', args: {} } }] } }] },
      { candidates: [{ finishReason: 'FUNCTION_CALL' }] },
    ], { path: gemini, done: false });
    expect(output.filter((chunk) => chunk.choices?.[0]?.finish_reason)).toMatchObject([
      { choices: [{ finish_reason: 'tool_calls' }] },
    ]);
  });

  it.each([
    { path: '/v1/messages', frames: messages, done: false },
    { path: '/v1/messages', frames: [...messages, { type: 'message_delta', delta: { stop_reason: 'end_turn' } }], done: true },
    { path: '/v1/responses', frames: responses, done: false },
    { path: '/v1/responses', frames: [...responses, { type: 'response.output_text.done', text: 'partial' }], done: true },
    { path: '/v1/responses', frames: [...responses, { type: 'response.incomplete', response: {} }], done: false },
    { path: '/v1/responses', frames: [...responses, { type: 'response.completed', response: { status: 'incomplete' } }], done: false },
    { path: gemini, frames: [geminiText], done: true },
  ])('未确认完成不补用量和成功结束块 $path %#', async ({ path, frames, done }) => {
    const { result, output } = await replayChat(frames, { path, done });
    expect(result.status).toBe('failed');
    expect(output.filter((item) => item.usage)).toEqual([]);
    expect(output.filter((item) => item.choices?.[0].finish_reason)).toMatchObject([
      { choices: [{ finish_reason: 'error' }] },
    ]);
  });

  it.each([
    { path: '/v1/messages', frames: [...messages, { type: 'message_stop' }] },
    { path: '/v1/responses', frames: [...responses, { type: 'response.completed', response: { status: 'completed' } }] },
    { path: gemini, frames: [{ candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }] }] },
    { path: gemini, frames: [geminiText, { candidates: [{ finishReason: 'STOP' }] }] },
  ])('确认完成后只在结束块与 DONE 之间发送用量 $path %#', async ({ path, frames }) => {
    const { output } = await replayChat(frames, { path, done: false });
    expect(output.filter((item) => item.usage)).toHaveLength(1);
    expect(output.slice(-3)).toMatchObject([
      { choices: [{ finish_reason: 'stop' }] },
      { choices: [], usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 } },
      '[DONE]',
    ]);
  });

  it('上游报错不发送用量', async () => {
    const { output, result } = await replayChat([...responses, { type: 'response.failed' }], { path: '/v1/responses' });
    expect(result.status).toBe('failed');
    expect(output.filter((item) => item.usage)).toEqual([]);
  });

  it('上游读取异常不发送用量', async () => {
    const writes: string[] = [];
    const session = createChatProxyStreamSession({
      downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: '/v1/messages',
      getStreamUsage: () => streamUsage,
      writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
    });
    let read = false;
    await expect(session.run({
      async read() {
        if (read) throw new Error('read interrupted');
        read = true;
        const sse = messages.map((item) => frame(item.type, item)).join('');
        return { done: false, value: new TextEncoder().encode(sse) };
      },
      async cancel() {}, releaseLock() {},
    }, { end() {} })).rejects.toThrow('read interrupted');
    expect(writes.join('')).toContain('partial');
    expect(writes.join('')).not.toContain('"usage"');
  });

  const response = { object: 'response', output_text: 'partial', usage: { input_tokens: 3, output_tokens: 1 } };
  const message = { type: 'message', content: [{ type: 'text', text: 'ok' }], usage: response.usage };
  const candidate = { content: { parts: [{ text: 'ok' }] } };

  it.each([
    ...['completed', 'incomplete', 'cancelled', 'in_progress', 'failed', 'queued', undefined].flatMap((status) => {
      const body = status ? { ...response, status } : response;
      return [body, { response: body }].map((payload) => ({
        path: '/v1/responses', payload, completed: status === 'completed', failed: status === 'failed',
      }));
    }),
    { path: '/v1/responses', payload: { type: 'response.completed', response }, completed: true },
    { path: '/v1/responses', payload: { type: 'response.completed', response: { ...response, status: 'incomplete' } }, completed: false, failed: true },
    { path: '/v1/responses', payload: { type: 'response.incomplete', response }, completed: false },
    { path: '/v1/messages', payload: { ...message, stop_reason: 'end_turn' }, completed: true },
    { path: '/v1/messages', payload: { ...message, stop_reason: null }, completed: false },
    { path: gemini, payload: { candidates: [{ ...candidate, finishReason: 'STOP' }] }, completed: true },
    { path: gemini, payload: { candidates: [candidate] }, completed: false },
    { path: gemini, payload: { choices: [{ message: { content: 'ok' }, finish_reason: 'stop' }] }, completed: true },
    { path: gemini, payload: { choices: [{ message: { content: 'ok' }, finish_reason: null }] }, completed: false },
  ])('整包 JSON 转流按上游完成信号决定是否补用量 $path %#', ({ path, payload, completed, failed }) => {
    const writes: string[] = [];
    const session = createChatProxyStreamSession({
      downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: path,
      getStreamUsage: () => streamUsage,
      writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
    });
    const result = session.consumeUpstreamFinalPayload(payload, JSON.stringify(payload));
    if (failed) {
      expect(result.status).toBe('failed');
      expect(writes).toEqual([]);
      return;
    }
    expect(writes.at(-1)?.trim()).toBe('data: [DONE]');
    const chunks = writes.slice(0, -1).map((line) => JSON.parse(line.slice(6)));
    expect(chunks.filter((chunk) => chunk.usage)).toHaveLength(completed ? 1 : 0);
    if (completed) {
      expect(chunks.at(-1)).toMatchObject({
        choices: [], usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 },
      });
    }
    expect(chunks.at(completed ? -2 : -1).choices[0].finish_reason).toBeTruthy();
  });
});
