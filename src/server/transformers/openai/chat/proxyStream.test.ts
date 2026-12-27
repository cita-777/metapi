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
    const pieces = ['x<', 'x<th', '<think>plan</thi', 'plain</thi', '<think>open'];
    const choices = pieces.map((content, index) => ({
      index, delta: { content }, ...(end === 'same' ? { finish_reason: 'stop' } : {}),
    }));
    const frames: unknown[] = [{ choices, ...(end === 'same' ? { usage } : {}) }];
    if (end === 'separate') {
      frames.push({ choices: choices.map(({ index }) => ({ index, finish_reason: 'stop' })), usage });
    }
    const { output } = await replayChat(frames, { done: end !== 'EOF' });
    expect(output.filter((item) => item === '[DONE]')).toHaveLength(1);
    expect(output.filter((item) => item.usage).map((item) => item.usage)).toEqual(
      end === 'same' || end === 'separate' ? [usage] : [],
    );
    for (const index of pieces.keys()) {
      const updates = output.flatMap((item) => item.choices ?? []).filter((choice) => choice.index === index);
      expect(updates.filter((choice) => choice.finish_reason)).toHaveLength(1);
      expect(updates.at(-1).finish_reason).toBe('stop');
      expect(updates.map((choice) => choice.delta?.content).join('')).toBe(['x<', 'x<th', '', 'plain</thi', ''][index]);
      expect(updates.map((choice) => choice.delta?.reasoning_content).join('')).toBe(['', '', 'plan</thi', '', 'open'][index]);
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
      { delta: { content: 'x' } }, { delta: { content: '<' } }, { finish_reason: 'length' },
    ]);
    expect(updates.filter((item) => item.finish_reason).map((item) => item.index)).toEqual([1, 0]);
  });

  it('只有暂存字符时先计入聚合再判断空响应', async () => {
    withConfig({ proxyEmptyContentFailEnabled: true });
    const { output, result } = await replayChat([{ choices: [{ index: 1, delta: { content: '<' } }] }], { done: false });
    expect(result.status).toBe('completed');
    expect(output.slice(-3)).toMatchObject([
      { choices: [{ index: 1, delta: { content: '<' } }] }, { choices: [{ index: 1, finish_reason: 'stop' }] }, '[DONE]',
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
  const geminiText = { choices: [{ index: 0, delta: { content: 'partial' } }] };

  it.each([
    { path: '/v1/messages', frames: messages, done: false },
    { path: '/v1/messages', frames: [...messages, { type: 'message_delta', delta: { stop_reason: 'end_turn' } }], done: true },
    { path: '/v1/responses', frames: responses, done: false },
    { path: '/v1/responses', frames: [...responses, { type: 'response.output_text.done', text: 'partial' }], done: true },
    { path: '/v1/responses', frames: [...responses, { type: 'response.incomplete', response: {} }], done: false },
    { path: '/v1/responses', frames: [...responses, { type: 'response.completed', response: { status: 'incomplete' } }], done: false },
    { path: gemini, frames: [geminiText], done: true },
  ])('未确认完成不补用量，仍补结束块 $path %#', async ({ path, frames, done }) => {
    const { result, output } = await replayChat(frames, { path, done });
    expect(result.status).toBe('completed');
    expect(output.filter((item) => item.usage)).toEqual([]);
    expect(output.filter((item) => item.choices?.[0].finish_reason)).toHaveLength(1);
    expect(output.at(-1)).toBe('[DONE]');
  });

  it.each([
    { path: '/v1/messages', frames: [...messages, { type: 'message_stop' }] },
    { path: '/v1/responses', frames: [...responses, { type: 'response.completed', response: { status: 'completed' } }] },
    { path: gemini, frames: [{ candidates: [{ content: { parts: [{ text: 'ok' }] }, finishReason: 'STOP' }] }] },
    { path: gemini, frames: [geminiText, { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }] },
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
        path: '/v1/responses', payload, completed: status === 'completed',
      }));
    }),
    { path: '/v1/responses', payload: { type: 'response.completed', response }, completed: true },
    { path: '/v1/responses', payload: { type: 'response.completed', response: { ...response, status: 'incomplete' } }, completed: false },
    { path: '/v1/responses', payload: { type: 'response.incomplete', response }, completed: false },
    { path: '/v1/messages', payload: { ...message, stop_reason: 'end_turn' }, completed: true },
    { path: '/v1/messages', payload: { ...message, stop_reason: null }, completed: false },
    { path: gemini, payload: { candidates: [{ ...candidate, finishReason: 'STOP' }] }, completed: true },
    { path: gemini, payload: { candidates: [candidate] }, completed: false },
    { path: gemini, payload: { choices: [{ message: { content: 'ok' }, finish_reason: 'stop' }] }, completed: true },
    { path: gemini, payload: { choices: [{ message: { content: 'ok' }, finish_reason: null }] }, completed: false },
  ])('整包 JSON 转流按上游完成信号决定是否补用量 $path %#', ({ path, payload, completed }) => {
    const writes: string[] = [];
    const session = createChatProxyStreamSession({
      downstreamFormat: 'openai', modelName: 'test', successfulUpstreamPath: path,
      getStreamUsage: () => streamUsage,
      writeLines: (lines) => writes.push(...lines), writeRaw: (chunk) => writes.push(chunk),
    });
    session.consumeUpstreamFinalPayload(payload, JSON.stringify(payload));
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
