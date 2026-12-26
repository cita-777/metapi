import { describe, expect, it } from 'vitest';

import { createChatProxyStreamSession } from './proxyStream.js';
import { config } from '../../../config.js';
import { withConfig } from '../../../test-fixtures/withConfig.js';

const frame = (type: string, payload: Record<string, unknown>) => (
  `event: ${type}\ndata: ${JSON.stringify({ type, ...payload })}\n\n`
);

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

async function replayChat(frames: unknown[]) {
  const writes: string[] = [];
  const session = createChatProxyStreamSession({
    downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: '/v1/chat/completions',
    writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
  });
  const input = frames.map((frame) => `data: ${JSON.stringify(frame)}\n\n`).join('') + 'data: [DONE]\n\n';
  const result = await session.run(new Response(input).body!.getReader(), { end() {} });
  return { result, output: writes.map((line) => line.includes('[DONE]') ? '[DONE]' : JSON.parse(line.slice(6))) };
}

describe('Chat 同协议流', () => {
  const usage = { prompt_tokens: 7, completion_tokens: 2, total_tokens: 9, provider_detail: { unit: 'tokens' } };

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

  it('只给尚未结束的 choice 补发结束块，保留原来的 index', async () => {
    const { output } = await replayChat([
      { choices: [{ index: 3, delta: { content: 'a' }, finish_reason: 'stop' }, { index: 5, delta: { content: 'b' } }] },
      { choices: [], usage },
    ]);
    expect(output.slice(1)).toMatchObject([
      { choices: [], usage }, { choices: [{ index: 5, finish_reason: 'stop' }] }, '[DONE]',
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
