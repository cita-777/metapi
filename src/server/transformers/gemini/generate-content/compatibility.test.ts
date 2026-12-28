import { describe, expect, it } from 'vitest';

import { geminiGenerateContentTransformer } from './index.js';

describe('Gemini 工具历史转 Chat', () => {
  const call = (name: string, id?: string) => ({ functionCall: { name, id } });
  const result = (name: string, id?: string) => ({ functionResponse: { name, id, response: { ok: true } } });
  const model = (...parts: unknown[]) => ({ role: 'model', parts });
  const user = (...parts: unknown[]) => ({ role: 'user', parts });
  const messages = (contents: unknown[]) => geminiGenerateContentTransformer.compatibility.buildOpenAiBodyFromGeminiRequest({
    body: { contents }, modelName: 'fixture', stream: false,
  }).messages;

  it('优先匹配显式 ID，缺 ID 的结果不会占用已有明确归属的同名调用', () => {
    expect(messages([
      model(call('lookup', 'first'), call('lookup', 'second'), call('lookup', 'third')),
      user(result('lookup', 'third'), result('lookup'), result('', 'first')),
    ])).toMatchObject([
      { tool_calls: [{ id: 'first' }, { id: 'second' }, { id: 'third' }] },
      { tool_call_id: 'third' }, { tool_call_id: 'second' }, { tool_call_id: 'first' },
    ]);
  });

  it('流中聚合的同名工具调用在下一轮仍按 ID 配对乱序结果', async () => {
    const tool_calls = ['first', 'second'].map((id, index) => ({
      id, index, type: 'function', function: { name: 'lookup', arguments: JSON.stringify({ index }) },
    }));
    const { candidates, error } = await stream(chunk({ tool_calls }) + chunk({}, 'tool_calls'));
    expect(error).toBeUndefined();
    expect(messages([candidates.at(-1)?.content, user(result('lookup', 'second'), result('lookup'))])).toMatchObject([
      { tool_calls: [{ id: 'first' }, { id: 'second' }] },
      { tool_call_id: 'second' }, { tool_call_id: 'first' },
    ]);
  });

  it('按名称和出现顺序关联并行与多轮调用，生成 ID 避开后续客户端 ID', () => {
    const history = [
      model(call('lookup'), call('other'), call('lookup')),
      user(result('lookup'), result('lookup'), result('other')),
      model(call('lookup'), call('lookup', 'call_0')),
      user(result('lookup', 'call_0'), result('lookup')),
    ];
    const original = structuredClone(history);
    const converted = messages(history);
    expect(converted).toMatchObject([
      { tool_calls: [{ id: 'call_1' }, { id: 'call_2' }, { id: 'call_3' }] },
      { tool_call_id: 'call_1' }, { tool_call_id: 'call_3' }, { tool_call_id: 'call_2' },
      { tool_calls: [{ id: 'call_4' }, { id: 'call_0' }] },
      { tool_call_id: 'call_0' }, { tool_call_id: 'call_4' },
    ]);
    expect(messages(history)).toEqual(converted);
    expect(history).toEqual(original);
  });

  it('缺少对应调用的结果保留原有标识或名称，不冒用其他调用的 ID', () => {
    expect(messages([
      model(call('lookup'), call('other', 'occupied')),
      user(result('lookup', 'call_0'), result('absent'), result('occupied'), result('lookup'), result('other')),
    ])).toMatchObject([
      { tool_calls: [{ id: 'call_1' }, { id: 'occupied' }] },
      { role: 'tool', tool_call_id: 'call_0' },
      { role: 'tool', tool_call_id: 'absent', content: '{"ok":true}' },
      { role: 'tool', tool_call_id: expect.not.stringMatching(/^(occupied|call_1)$/) },
      { role: 'tool', tool_call_id: 'call_1' }, { role: 'tool', tool_call_id: 'occupied' },
    ]);
    expect(messages([user(result(''))])).toEqual([{ role: 'tool', tool_call_id: 'tool_0', content: '{"ok":true}' }]);
  });

  it('同一条内容先交付全部结果，再按原顺序交付文本和图片，兼容下划线写法', () => {
    const converted = messages([
      model({ function_call: { name: 'lookup', id: 'a' } }, call('lookup', 'b')),
      user({ text: 'before' }, { function_response: { name: 'lookup', id: 'b', response: { n: 2 } } },
        { inline_data: { mime_type: 'image/png', data: 'AA==' } }, result('lookup'), { text: 'after' }),
    ]);
    expect(converted).toMatchObject([
      { role: 'assistant', tool_calls: [{ id: 'a' }, { id: 'b' }] },
      { role: 'tool', tool_call_id: 'b', content: '{"n":2}' },
      { role: 'tool', tool_call_id: 'a', content: '{"ok":true}' },
      { role: 'user', content: [
        { type: 'text', text: 'before' }, { type: 'image_url', image_url: { url: 'data:image/png;base64,AA==' } },
        { type: 'text', text: 'after' },
      ] },
    ]);
  });
});

const chunk = (delta: Record<string, unknown>, finish_reason: string | null = null) => (
  `data: ${JSON.stringify({ id: 'chatcmpl-1', model: 'upstream', choices: [{ index: 0, delta, finish_reason }] })}\n\n`
);

async function stream(sse: string) {
  const writes: Record<string, unknown>[] = [];
  const payloads: unknown[] = [];
  const error = await geminiGenerateContentTransformer.compatibility.streamCompatibleGemini({
    model: 'gemini-test',
    reader: new Response(sse).body!.getReader(),
    onPayload: (payload) => payloads.push(payload),
    usage: () => ({ promptTokens: 3, completionTokens: 1, totalTokens: 4 }),
    write: (payload) => writes.push(payload),
  }).then(() => undefined, (failure: Error) => failure.message);
  const candidates = writes.map((payload) => (payload.candidates as Array<Record<string, unknown>>)[0]);
  return { candidates, error, payloads, writes };
}

describe('geminiGenerateContentTransformer.compatibility.streamCompatibleGemini', () => {
  it('re-frames chat deltas and only completes the candidate on the terminal frame', async () => {
    const { candidates, error, payloads, writes } = await stream([
      chunk({ role: 'assistant' }),
      chunk({ content: 'ok ' }),
      ': keep-alive\n\n',
      'data: not-json\n\n',
      chunk({ content: 'gemini' }),
      chunk({}, 'stop'),
      'data: [DONE]\n\n',
    ].join(''));

    expect(error).toBeUndefined();
    expect(payloads).toHaveLength(4);
    expect(candidates.map((candidate) => candidate.content)).toEqual([
      { role: 'model', parts: [{ text: 'ok ' }] },
      { role: 'model', parts: [{ text: 'gemini' }] },
      { role: 'model', parts: [] },
    ]);
    expect(candidates.map((candidate) => candidate.finishReason)).toEqual([undefined, undefined, 'STOP']);
    expect(writes.at(-1)?.usageMetadata).toEqual({ promptTokenCount: 3, candidatesTokenCount: 1, totalTokenCount: 4 });
  });

  it('treats [DONE] as completion even without a finish_reason', async () => {
    const { candidates, error } = await stream(`${chunk({ content: 'ok' })}data: [DONE]\n\n`);

    expect(error).toBeUndefined();
    expect(candidates.at(-1)?.finishReason).toBe('STOP');
  });

  it('fails a stream that ends without any terminal marker instead of faking STOP', async () => {
    const { candidates, error } = await stream(chunk({ content: 'partial' }));

    expect(error).toBe('Incomplete upstream stream');
    expect(candidates).toHaveLength(1);
    expect(candidates[0]?.finishReason).toBeUndefined();
  });

  it('Messages 在 message_stop 前读取中断时不交付未关闭的工具和排在它后面的正文', async () => {
    const frames = [
      { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'call_1', name: 'read', input: {} } },
      { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{}' } },
      { type: 'content_block_start', index: 1, content_block: { type: 'text', text: 'after' } },
      { type: 'message_delta', delta: { stop_reason: 'tool_use' } },
    ];
    const writes: unknown[] = [];
    await expect(geminiGenerateContentTransformer.compatibility.streamCompatibleGemini({
      model: 'gemini-test',
      reader: {
        async read() {
          const frame = frames.shift();
          if (!frame) throw new Error('interrupted');
          return { done: false, value: new TextEncoder().encode('data: ' + JSON.stringify(frame) + '\n\n') };
        },
        async cancel() {},
        releaseLock() {},
      },
      onPayload() {}, usage: () => undefined, write: (payload) => writes.push(payload),
    })).rejects.toThrow('interrupted');
    expect(writes).toEqual([]);
  });

  it('surfaces in-stream upstream errors from compatible protocols', async () => {
    const failed = `event: response.failed\ndata: ${JSON.stringify({
      type: 'response.failed', response: { status: 'failed', error: { message: 'upstream broke' } },
    })}\n\n`;

    expect((await stream(`${chunk({ content: 'partial' })}${failed}`)).error).toBe('upstream broke');
    expect((await stream(`data: ${JSON.stringify({ error: { message: 'chat broke' } })}\n\n`)).error).toBe('chat broke');
  });

  it('flushes pending think-tag prefix text before the terminal frame', async () => {
    const { candidates, error } = await stream([
      chunk({ content: '<think>plan</thi' }),
      chunk({}, 'stop'),
      'data: [DONE]\n\n',
    ].join(''));

    expect(error).toBeUndefined();
    expect(candidates.map((candidate) => candidate.content)).toEqual([
      { role: 'model', parts: [{ text: 'plan', thought: true }] },
      { role: 'model', parts: [{ text: '</thi', thought: true }] },
      { role: 'model', parts: [] },
    ]);
    expect(candidates.at(-1)?.finishReason).toBe('STOP');
  });

  it('cancels an open upstream reader when an error frame throws mid-stream', async () => {
    let cancelled = false;
    const reader = {
      async read() {
        return {
          done: false,
          value: new TextEncoder().encode(`data: ${JSON.stringify({ error: { message: 'midstream error' } })}\n\n`),
        };
      },
      async cancel() {
        cancelled = true;
      },
      releaseLock() {},
    };
    await expect(geminiGenerateContentTransformer.compatibility.streamCompatibleGemini({
      model: 'gemini-test',
      reader,
      onPayload: () => {},
      usage: () => undefined,
      write: () => {},
    })).rejects.toThrow('midstream error');
    expect(cancelled).toBe(true);
  });

  it('keeps context.toolCalls synchronized so Responses delta + done do not duplicate arguments', async () => {
    const sse = [
      `event: response.output_item.added\ndata: ${JSON.stringify({
        type: 'response.output_item.added',
        output_index: 0,
        item: { id: 'fc_1', type: 'function_call', call_id: 'call_1', name: 'lookup' },
      })}\n\n`,
      `event: response.function_call_arguments.delta\ndata: ${JSON.stringify({
        type: 'response.function_call_arguments.delta',
        output_index: 0,
        item_id: 'fc_1',
        call_id: 'call_1',
        delta: '{"x":1}',
      })}\n\n`,
      `event: response.function_call_arguments.done\ndata: ${JSON.stringify({
        type: 'response.function_call_arguments.done',
        output_index: 0,
        item_id: 'fc_1',
        call_id: 'call_1',
        arguments: '{"x":1}',
      })}\n\n`,
      `event: response.completed\ndata: ${JSON.stringify({
        type: 'response.completed',
        response: { id: 'resp_1', status: 'completed' },
      })}\n\n`,
      'data: [DONE]\n\n',
    ].join('');

    const { candidates, error } = await stream(sse);
    expect(error).toBeUndefined();
    expect(candidates.at(-1)?.content).toEqual({
      role: 'model',
      parts: [{ functionCall: { id: 'call_1', name: 'lookup', args: { x: 1 } } }],
    });
  });

  it.each([
    ['length', 'MAX_TOKENS'],
    ['content_filter', 'SAFETY'],
  ] as const)('preserves %s -> %s when a trailing usage chunk has empty choices', async (openaiReason, geminiReason) => {
    const sse = [
      `data: ${JSON.stringify({ id: 'chatcmpl-1', model: 'gpt-4o', choices: [{ index: 0, delta: { content: 'hi' }, finish_reason: openaiReason }] })}\n\n`,
      `data: ${JSON.stringify({ id: 'chatcmpl-1', model: 'gpt-4o', choices: [], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } })}\n\n`,
      'data: [DONE]\n\n',
    ].join('');

    const { candidates, error } = await stream(sse);
    expect(error).toBeUndefined();
    expect(candidates.at(-1)?.finishReason).toBe(geminiReason);
  });
});

describe('geminiGenerateContentTransformer.stream.getStreamError', () => {
  it('reports the first error payload in a parsed native batch', () => {
    const { getStreamError } = geminiGenerateContentTransformer.stream;

    expect(getStreamError([{ candidates: [] }])).toBeUndefined();
    expect(getStreamError([{ candidates: [] }, { error: { code: 500, message: 'native broke' } }])).toBe('native broke');
    expect(getStreamError([{ error: { code: 500 } }])).toBe('Gemini upstream stream failed');
  });
});

it.each([true, false])('兼容流中只有一个 choice 结束时不能宣告全部完成 (有下标=%s)', async (indexed) => {
  const choices = [{ delta: {}, finish_reason: 'stop' }, { delta: {} }]
    .map((choice, index) => indexed ? { ...choice, index } : choice);
  const { error, writes } = await stream(`data: ${JSON.stringify({ choices })}\n\n`);
  expect(error).toContain('finishReason');
  expect(writes).toHaveLength(0);
});

it.each([
  'data: {"choices":[],"usage":{"total_tokens":3}}\n\ndata: [DONE]\n\n',
  'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n',
])('兼容协议不以单独的用量或未完成的消息宣告成功 %j', async (raw) => {
  const { error, writes } = await stream(raw);
  expect(error).toBe('Incomplete upstream stream');
  expect(writes).toHaveLength(0);
});
