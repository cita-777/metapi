import { describe, expect, it } from 'vitest';

import { createChatProxyStreamSession } from './proxyStream.js';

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
    { block: { type: 'tool_use', id: 'empty', name: 'Run', input: {} }, deltas: [] },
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
