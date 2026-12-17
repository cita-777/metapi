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
});

describe('geminiGenerateContentTransformer.stream.getStreamError', () => {
  it('reports the first error payload in a parsed native batch', () => {
    const { getStreamError } = geminiGenerateContentTransformer.stream;

    expect(getStreamError([{ candidates: [] }])).toBeUndefined();
    expect(getStreamError([{ candidates: [] }, { error: { code: 500, message: 'native broke' } }])).toBe('native broke');
    expect(getStreamError([{ error: { code: 500 } }])).toBe('Gemini upstream stream failed');
  });
});
