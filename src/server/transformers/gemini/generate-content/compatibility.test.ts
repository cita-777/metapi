import { describe, expect, it } from 'vitest';

import { geminiGenerateContentTransformer } from './index.js';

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

  it('surfaces in-stream upstream errors from compatible protocols', async () => {
    const failed = `event: response.failed\ndata: ${JSON.stringify({
      type: 'response.failed', response: { status: 'failed', error: { message: 'upstream broke' } },
    })}\n\n`;

    expect((await stream(`${chunk({ content: 'partial' })}${failed}`)).error).toBe('upstream broke');
    expect((await stream(`data: ${JSON.stringify({ error: { message: 'chat broke' } })}\n\n`)).error).toBe('chat broke');
  });

  it('flushes pending think-tag prefix text before the terminal frame', async () => {
    const { candidates, error } = await stream([
      chunk({ content: 'a <' }),
      chunk({}, 'stop'),
      'data: [DONE]\n\n',
    ].join(''));

    expect(error).toBeUndefined();
    expect(candidates.map((candidate) => candidate.content)).toEqual([
      { role: 'model', parts: [{ text: 'a ' }] },
      { role: 'model', parts: [{ text: '<' }] },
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

it('兼容流中只有一个 choice 结束时不能宣告全部完成', async () => {
  const { error, writes } = await stream('data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"},{"index":1,"delta":{}}]}\n\n');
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
