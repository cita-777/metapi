import { fetchMock } from '../../test-fixtures/undiciMock.js';
import {
  downstreamFormats, downstreamPath, geminiHistory, sseData, useProxyConformance, type DownstreamFormat,
} from '../../test-fixtures/proxyConformance.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import { beforeAll, describe, expect, it } from 'vitest';

const harness = useProxyConformance();
const modes = ['json', 'stream', 'split'] as const;
type Mode = typeof modes[number];
const word = '雪🙂';
const chat = (delta: object, finish_reason?: string) => ({ choices: [{ index: 0, delta, finish_reason }] });
const gemini = (text: string, finishReason?: string) => ({
  candidates: [{ index: 0, content: { role: 'model', parts: text ? [{ text }] : [] }, finishReason }],
});
const message = (content: object[], id = 'msg_1') => ({ type: 'message', id, role: 'assistant', content });
const response = (output: object[]) => ({ object: 'response', status: 'completed', output });
const completed = (output: object[]) => ({ type: 'response.completed', response: response(output) });
const pos = { item_id: 'msg_1', output_index: 0, content_index: 0 };
const stop = { type: 'message_stop' };
const matrix = downstreamFormats.flatMap((downstream) => downstreamFormats.map((source) => ({ source, downstream })));

beforeAll(() => {
  fetchMock.mockImplementation(async (url: string, init: RequestInit) => {
    const result = await fetch(url.replace('https://127.0.0.1:', 'http://127.0.0.1:'), init);
    if (!result.body || !result.headers.get('content-type')?.includes('text/event-stream')) return result;
    // HTTP 可能合并写入。在真实回环响应进入代理时逐字节交付，确保拆开 CRLF 和多字节字符。
    const body = result.body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        for (const byte of chunk) controller.enqueue(Uint8Array.of(byte));
      },
    }));
    return new Response(body, { headers: result.headers });
  });
});

async function replay(downstream: DownstreamFormat, source: DownstreamFormat, mode: Mode,
  upstream: object[] | Record<string, unknown>, encodeSse?: (frames: unknown[]) => string, disconnect = false) {
  const stream = mode !== 'json';
  const platform = source === 'chat' && downstream === 'gemini' ? 'new-api'
    : { chat: 'gemini', messages: 'claude', responses: 'openai', gemini: 'gemini' }[source];
  const body = {
    ...(source === 'gemini' && downstream !== 'gemini' ? geminiHistory(downstream) : {}),
    ...(stream && downstream === 'chat' ? { stream_options: { include_usage: true } } : {}),
  };
  const result = await harness.replay({ downstream, platform, upstream, stream, body, encodeSse, disconnect });
  const path = source === 'chat' && platform === 'gemini' ? '/v1beta/openai/chat/completions'
    : downstreamPath(source, 'matrix-answer', stream).split('?')[0];
  expect(result.paths).toEqual([path]);
  return result;
}

const refusal = '不能';
const declined = { type: 'refusal', refusal: refusal.repeat(2) };
const output = [message([declined])];
const refusalFrames = [
  ...[refusal, refusal].map((delta) => ({ type: 'response.refusal.delta', ...pos, delta })),
  { type: 'response.refusal.done', ...pos, refusal: declined.refusal },
  { type: 'response.output_item.done', output_index: 0, item: output[0] }, completed(output),
];

describe.each(matrix.filter(({ source }) => source === 'chat' || source === 'responses'))(
  '$downstream 接收 $source 拒答', ({ downstream, source }) => {
    it.each(modes)('拒答只占拒答字段，重复的真实增量按顺序保留 %s', async (mode) => {
      withConfig({ proxyEmptyContentFailEnabled: true });
      const upstream = source === 'chat'
        ? mode === 'stream' ? [chat({ refusal }), chat({ refusal }), chat({}, 'stop')]
          : { choices: [{ message: { role: 'assistant', content: null, refusal: declined.refusal }, finish_reason: 'stop' }] }
        : mode === 'stream' ? refusalFrames : response(output);
      const { raw, log } = await replay(downstream, source, mode, upstream);
      expect(log.status).toBe('success');
      const frames = raw.startsWith('{') ? [JSON.parse(raw)] : sseData(raw);
      if (downstream === 'chat') {
        const parts = frames.flatMap((e) => e.choices ?? []).map((choice) => choice.message ?? choice.delta);
        expect(parts.map((p) => p.refusal).join('')).toBe(declined.refusal);
        expect(parts.map((p) => p.content).join('')).toBe('');
      } else if (downstream === 'responses') {
        const final = mode === 'json' ? frames[0] : frames.find((e) => e.type === 'response.completed').response;
        expect(final.output).toMatchObject([{ type: 'message', content: [declined] }]);
        expect(final.output_text ?? '').toBe('');
        if (mode !== 'json') {
          expect(frames.filter((e) => e.type === 'response.refusal.delta').map((e) => e.delta).join('')).toBe(declined.refusal);
          expect(frames.filter((e) => e.type === 'response.refusal.done')).toMatchObject([{ refusal: declined.refusal }]);
        }
      } else if (downstream === 'messages') {
        expect(frames.flatMap((e) => e.content ?? [e.delta]).map((p) => p?.text).join('')).toBe(declined.refusal);
        expect(mode === 'json' ? frames[0].stop_reason : frames.at(-2).delta.stop_reason).toBe('end_turn');
      } else {
        expect(frames.flatMap((e) => e.candidates[0].content.parts).map((p) => p.text).join('')).toBe(declined.refusal);
        expect(frames.at(-1).candidates[0].finishReason).toBe('STOP');
      }
    });
  },
);

it.each(['chat', 'messages', 'gemini'] as const)('%s 保留只有 refusal.done 的拒答', async (downstream) => {
  const { raw } = await replay(downstream, 'responses', 'stream', [refusalFrames[2], completed([])]);
  expect(raw.split(declined.refusal)).toHaveLength(2);
});

const filtered = {
  chat: { choices: [{ message: { content: null }, finish_reason: 'content_filter' }] },
  responses: { object: 'response', output: [], status: 'incomplete', incomplete_details: { reason: 'content_filter' } },
  messages: { ...message([]), stop_reason: 'refusal' },
  gemini: gemini('', 'SAFETY'),
};
const filterEvents = {
  chat: [chat({}, 'content_filter')],
  responses: [{ type: 'response.incomplete', response: filtered.responses }],
  messages: [{ type: 'message_delta', delta: { stop_reason: 'refusal' } }, stop],
  gemini: [filtered.gemini],
};
describe.each(matrix)('$downstream 接收 $source 空拦截', ({ source, downstream }) => {
  it.each(modes)('保留结束状态，不把上游封套变成正文 %s', async (mode) => {
    withConfig({ proxyEmptyContentFailEnabled: true });
    const { raw, log } = await replay(downstream, source, mode, mode === 'stream' ? filterEvents[source] : filtered[source]);
    expect(log.status).toBe('success');
    const frames = raw.startsWith('{') ? [JSON.parse(raw)] : sseData(raw);
    if (downstream === 'chat') {
      const choices = frames.flatMap((e) => e.choices ?? []);
      expect(choices.at(-1).finish_reason).toBe('content_filter');
      expect(choices.map((c) => (c.message ?? c.delta)?.content).join('')).toBe('');
    } else if (downstream === 'responses') {
      const end = mode === 'json' ? frames[0] : frames.find((e) => e.type === 'response.incomplete')?.response;
      expect(end).toMatchObject({ status: 'incomplete', incomplete_details: { reason: 'content_filter' } });
      expect(end.output_text ?? '').toBe('');
    } else if (downstream === 'messages') {
      expect(mode === 'json' ? frames[0].stop_reason : frames.at(-2).delta.stop_reason).toBe('refusal');
      expect(frames.flatMap((e) => e.content ?? [e.delta]).map((p) => p?.text).join('')).toBe('');
    } else {
      expect(frames.at(-1).candidates[0].finishReason).toBe('SAFETY');
      expect(frames.flatMap((e) => e.candidates[0].content?.parts ?? []).map((p) => p.text).join('')).toBe('');
    }
    expect(raw).not.toContain('\\"');
  });
});

it.each([false, true])('推理项在声明、关闭和终帧重复签名，只逐项交付一次，含摘要=%s', async (summary) => {
  const items = [0, 1].map((index) => ({
    type: 'reasoning', id: 'rs_' + index, encrypted_content: 'opaque',
    summary: summary ? [{ type: 'summary_text', text: 'xx' }] : [],
  }));
  const frames = items.flatMap((item, output_index) => [
    { type: 'response.output_item.added', output_index, item: { ...item, summary: [] } },
    ...(summary ? ['x', 'x'].map((delta) => ({ type: 'response.reasoning_summary_text.delta', output_index, item_id: item.id, delta })) : []),
    { type: 'response.output_item.done', output_index, item },
  ]);
  const { raw } = await replay('messages', 'responses', 'stream', [...frames, completed(items)]);
  const deltas = sseData(raw).flatMap((e) => e.delta ?? []);
  expect(deltas.filter((e) => e.type === 'signature_delta').map((e) => e.signature)).toEqual(['opaque', 'opaque']);
  expect(deltas.map((e) => e.thinking).join('')).toBe(summary ? 'xxxx' : '');
});

function counts(zero: boolean) {
  const input = zero ? 0 : 12;
  const out = zero ? 0 : 7;
  const cached = zero ? 0 : 5;
  const reasoning = zero ? 0 : 3;
  return {
    chat: { prompt_tokens: input, completion_tokens: out, total_tokens: input + out,
      prompt_tokens_details: { cached_tokens: cached }, completion_tokens_details: { reasoning_tokens: reasoning } },
    responses: { input_tokens: input, output_tokens: out, total_tokens: input + out,
      input_tokens_details: { cached_tokens: cached }, output_tokens_details: { reasoning_tokens: reasoning } },
    messages: { input_tokens: input, output_tokens: out },
    gemini: { promptTokenCount: input, candidatesTokenCount: out - reasoning, totalTokenCount: input + out,
      cachedContentTokenCount: cached, thoughtsTokenCount: reasoning },
    log: { promptTokens: input, completionTokens: out, totalTokens: input + out },
  };
}

function sample(source: DownstreamFormat, mode: Mode, usage?: object) {
  const part = { type: 'text', text: word };
  const items = [message([{ type: 'output_text', text: word }])];
  const stream = mode === 'stream';
  switch (source) {
    case 'chat': return stream ? [chat({ content: word }), { ...chat({}, 'stop'), usage }]
      : { choices: [{ message: { role: 'assistant', content: word }, finish_reason: 'stop' }], usage };
    case 'responses': return stream ? [
      { type: 'response.output_text.delta', ...pos, delta: word },
      { type: 'response.completed', response: { ...response(items), usage } },
    ] : { ...response(items), usage };
    case 'messages': return stream ? [
      { type: 'message_start', message: { ...message([]), usage } },
      { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
      { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: word } },
      { type: 'content_block_stop', index: 0 },
      { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage }, stop,
    ] : { ...message([part]), stop_reason: 'end_turn', usage };
    case 'gemini': return stream ? [gemini(word), { ...gemini('', 'STOP'), usageMetadata: usage }]
      : { ...gemini(word, 'STOP'), usageMetadata: usage };
  }
}

const usageRows = matrix.filter(({ source, downstream }) => source !== 'messages' || downstream === 'messages');
describe.each(usageRows)('$downstream 接收 $source 用量', ({ source, downstream }) => {
  for (const kind of ['正常', '显式零', '缺失']) {
    it.each(modes)(kind + ' %s', async (mode) => {
      const expected = kind === '缺失' ? undefined : counts(kind === '显式零');
      const { raw, log } = await replay(downstream, source, mode, sample(source, mode, expected?.[source]));
      expect(log).toMatchObject({ status: 'success', ...(expected?.log ?? { totalTokens: null, estimatedCost: null }) });
      expect(parseProxyLogMetadata(log.errorMessage!).usageSource).toBe(expected ? 'upstream' : 'unknown');
      const events = raw.startsWith('{') ? [JSON.parse(raw)] : sseData(raw);
      if (downstream === 'messages') {
        if (source !== 'messages' && expected) {
          const usage = mode === 'json' ? events[0].usage : events.at(-2).usage;
          expect(usage.cache_read_input_tokens).toBe(expected.chat.prompt_tokens_details.cached_tokens);
        }
        if (mode === 'json') {
          expect(events[0].usage.output_tokens).toBe(expected?.messages.output_tokens ?? 0);
        } else {
          const ends = events.filter((e) => e.type === 'message_delta');
          expect(ends).toHaveLength(1);
          expect(ends[0].usage?.output_tokens).toBe(expected?.messages.output_tokens ?? (source === 'messages' && mode === 'stream' ? undefined : 0));
          expect(events.at(-1).type).toBe('message_stop');
        }
        return;
      }
      const usage = events.map((e) => downstream === 'gemini' ? e.usageMetadata
        : downstream === 'responses' && mode !== 'json' ? e.response?.usage : e.usage).filter(Boolean);
      expect(usage).toEqual(expected ? [expected[downstream]] : []);
      if (downstream === 'chat' && mode !== 'json' && source !== 'chat' && expected) {
        expect(events.slice(-2)).toMatchObject([{ choices: [], usage: expected.chat }, '[DONE]']);
      }
    });
  }
});

describe.each(['chat', 'responses', 'gemini'] as const)('Messages 从 %s 接收流', (source) => {
  it('有用量但未完成时不发终帧，仍按实报结算', async () => {
    const expected = counts(false);
    const first = source === 'chat' ? { ...chat({ content: word }), usage: expected.chat }
      : source === 'gemini' ? { ...gemini(word), usageMetadata: expected.gemini }
        : { type: 'response.output_text.delta', ...pos, delta: word, usage: expected.responses };
    const { raw, log } = await replay('messages', source, 'stream', [first]);
    expect(raw).toContain(word);
    expect(raw).not.toMatch(/message_delta|message_stop/);
    expect(log).toMatchObject({ status: 'failed', ...expected.log });
    expect(JSON.parse(log.billingDetails!)).toMatchObject({ breakdown: { totalCost: log.estimatedCost } });
  });
});

function encode(frames: unknown[], ending: string) {
  let cursor = 0;
  const eol = () => ending === 'mixed' ? ['\r', '\r\n', '\n', '\r\n'][cursor++ % 4] : ending;
  return ': ping' + eol() + eol() + eol() + frames.map((frame) => {
    const json = JSON.stringify(frame);
    return 'data: {' + eol() + 'data: ' + json.slice(1) + eol() + eol();
  }).join('');
}

// 原生 Gemini 可能保留原始行尾和多行 data，独立按 SSE 规则读取客户端事件。
function readEvents(raw: string) {
  return raw.replace(/\r\n?/g, '\n').split('\n\n').flatMap((block) => {
    const data = block.split('\n').filter((line) => line.startsWith('data:')).map((line) => line.slice(5)).join('\n').trim();
    return data && data !== '[DONE]' ? [JSON.parse(data)] : [];
  });
}

describe.each(matrix)('$downstream 接收 $source SSE', ({ source, downstream }) => {
  const expected = counts(false);
  it.each(['\n', '\r\n', '\r', 'mixed'])('逐字节交付多行事件，行尾 %j', async (ending) => {
    const { raw, log } = await replay(downstream, source, 'stream', sample(source, 'stream', expected[source]), (f) => encode(f, ending));
    expect(log).toMatchObject({ status: 'success', ...expected.log });
    const frames = readEvents(raw);
    const text = frames.flatMap((e) => {
      if (downstream === 'chat') return e.choices?.[0]?.delta.content;
      if (downstream === 'responses') return e.type === 'response.output_text.delta' ? e.delta : '';
      if (downstream === 'messages') return e.delta?.text;
      return e.candidates[0].content?.parts.map((p: { text: string }) => p.text);
    }).join('');
    expect(text).toBe(word);
  });

  it.each([false, true])('单 CR 多帧在终帧前中断，不得宣告完成，断连=%s', async (disconnect) => {
    const partial = source === 'chat' ? { ...chat({ content: word }), usage: expected.chat }
      : source === 'gemini' ? { ...gemini(word), usageMetadata: expected.gemini }
        : source === 'responses' ? { type: 'response.output_text.delta', ...pos, delta: word, usage: expected.responses }
          : { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: word }, usage: expected.messages };
    const { raw, log } = await replay(downstream, source, 'stream', [partial, partial], (f) => encode(f, '\r'), disconnect);
    expect(log).toMatchObject({ status: 'failed', ...expected.log });
    expect(raw).not.toContain('[DONE]');
    expect(raw).toContain(word);
    for (const frame of readEvents(raw)) {
      expect(frame.type).not.toBe('message_stop');
      expect(frame.type).not.toBe('response.completed');
      expect(frame.candidates?.[0].finishReason).toBeUndefined();
      expect(frame.choices?.[0]?.finish_reason).not.toBe('stop');
    }
  });
});

it.each(modes)('Gemini 保留 Responses 中正文、工具、拒答与后续正文的顺序 %s', async (mode) => {
  const first = message([{ type: 'output_text', text: '开头' }]);
  const tool = { type: 'function_call', id: 'fc_a', call_id: 'a', name: 'read', arguments: '{}' };
  const last = message([declined, { type: 'output_text', text: '结尾' }], 'msg_2');
  const items = [first, tool, last];
  const frames = [
    ...items.map((item, output_index) => ({ type: 'response.output_item.done', item, output_index })),
    completed(items),
  ];
  const { raw } = await replay('gemini', 'responses', mode, mode === 'stream' ? frames : response(items));
  const events = mode === 'json' ? [JSON.parse(raw)] : sseData(raw);
  expect(events.flatMap((e) => e.candidates[0].content.parts)).toEqual([
    { text: '开头' }, { functionCall: { id: 'a', name: 'read', args: {} } }, { text: declined.refusal }, { text: '结尾' },
  ]);
});

it.each(modes)('Responses 保留同一 Chat 回复的正文、拒答和工具 %s', async (mode) => {
  const fields = { content: '开头', refusal, tool_calls: [{ id: 'a', type: 'function', function: { name: 'read', arguments: '{}' } }] };
  const { raw } = await replay('responses', 'chat', mode, mode === 'stream' ? [chat(fields, 'tool_calls')]
    : { choices: [{ message: fields, finish_reason: 'tool_calls' }] });
  const final = mode === 'json' ? JSON.parse(raw) : sseData(raw).at(-2).response;
  expect(final.output.flatMap((item: { content?: object[] }) => item.content ?? [item])).toMatchObject([
    { type: 'output_text', text: '开头' }, { type: 'refusal', refusal }, { type: 'function_call', call_id: 'a', arguments: '{}' },
  ]);
  expect(final.output_text).toBe('开头');
});

it.each(['responses', 'chat', 'messages'] as const)('%s 聚合失败的 Responses 终帧时只按实报结算一次', async (downstream) => {
  withConfig({ proxyMaxChannelAttempts: 1 });
  const { raw, log, paths } = await harness.replay({
    downstream, platform: 'openai', stream: false, expectedStatus: 502,
    upstream: [
      { type: 'response.output_text.delta', ...pos, delta: word },
      { type: 'response.completed', response: { status: 'failed', output: [], usage: counts(false).responses } },
    ],
  });
  expect(paths).toEqual(['/v1/responses']);
  expect(JSON.parse(raw)).toMatchObject({ error: { type: 'upstream_error' } });
  expect(log).toMatchObject({ status: 'failed', httpStatus: 502, retryCount: 0, ...counts(false).log });
  expect(parseProxyLogMetadata(log.errorMessage!).usageSource).toBe('upstream');
  expect(log.estimatedCost).toBeGreaterThan(0);
  expect(JSON.parse(log.billingDetails!)).toMatchObject({ usage: counts(false).log, breakdown: { totalCost: log.estimatedCost } });
});

it.each([
  ['content_filter', 'refusal'], ['max_output_tokens', 'max_tokens'],
])('Responses %s 后补报的用量只计入账单，不重复结束 Messages', async (reason, stop_reason) => {
  const { raw, log } = await replay('messages', 'responses', 'stream', [
    { type: 'response.incomplete', response: { ...filtered.responses, incomplete_details: { reason } } },
    { type: 'response.usage', usage: counts(false).responses },
  ]);
  const events = sseData(raw);
  expect(events.filter((e) => e.type === 'message_delta')).toMatchObject([{ delta: { stop_reason }, usage: { output_tokens: 0 } }]);
  expect(events.filter((e) => e.type === 'message_stop')).toHaveLength(1);
  expect(log).toMatchObject({ ...counts(false).log, status: 'success' });
  expect(parseProxyLogMetadata(log.errorMessage!).usageSource).toBe('upstream');
});

it('Gemini 后续补报的用量仅用于结算，不能覆盖已经结束的 Messages', async () => {
  const { raw, log } = await replay('messages', 'gemini', 'stream', [
    { ...gemini(word, 'STOP'), usageMetadata: { candidatesTokenCount: 2 } },
    { usageMetadata: counts(false).gemini },
  ]);
  expect(sseData(raw).filter((e) => e.type === 'message_delta')).toMatchObject([{ usage: { output_tokens: 2 } }]);
  expect(sseData(raw).filter((e) => e.type === 'message_stop')).toHaveLength(1);
  expect(log).toMatchObject({ ...counts(false).log, status: 'success' });
});

describe.each(['chat', 'gemini', 'messages'] as const)('%s 接收带有多个拒答的 Responses 快照', (downstream) => {
  it.each(['stream', 'split'] as const)('只有终帧时正文、拒答与工具仍按原顺序交付 %s', async (mode) => {
    const items = [
      message([{ type: 'output_text', text: '开头' }]),
      { type: 'function_call', id: 'fc_a', call_id: 'a', name: 'read', arguments: '{}' },
      message([declined, { type: 'output_text', text: '结尾' }, declined], 'msg_2'),
    ];
    const { raw, log } = await replay(downstream, 'responses', mode, mode === 'stream' ? [completed(items)] : response(items));
    expect(log.status).toBe('success');
    const values = sseData(raw).flatMap((e) => {
      if (downstream === 'gemini') return e.candidates[0].content.parts.map((p: { text?: string; functionCall?: { name: string } }) => p.text || p.functionCall?.name);
      if (downstream === 'messages') return e.delta?.text || e.content_block?.name || '';
      const delta = e.choices?.[0]?.delta;
      return [delta?.content, delta?.refusal, delta?.tool_calls?.[0].function.name];
    });
    expect(values.join('')).toBe('开头read' + declined.refusal + '结尾' + declined.refusal);
  });
});

it('Gemini 按首次出现的槽位交付稀疏下标的 Chat 工具和后续拒答', async () => {
  const { raw, log } = await replay('gemini', 'chat', 'stream', [
    chat({ tool_calls: [{ index: 7, id: 'a', type: 'function', function: { name: 'read', arguments: '{}' } }] }),
    chat({ refusal }, 'tool_calls'),
  ]);
  expect(log.status).toBe('success');
  expect(sseData(raw).flatMap((e) => e.candidates[0].content.parts)).toEqual([
    { functionCall: { id: 'a', name: 'read', args: {} } }, { text: refusal },
  ]);
});

it('仅终帧提供的多个推理项各自保留签名', async () => {
  const items = ['one', 'two'].map((encrypted_content) => ({
    type: 'reasoning', id: 'rs_' + encrypted_content, encrypted_content, summary: [],
  }));
  const { raw } = await replay('messages', 'responses', 'stream', [completed(items)]);
  expect(sseData(raw).flatMap((e) => e.delta?.signature ?? [])).toEqual(['one', 'two']);
});

it.each(['chat', 'messages', 'gemini'] as const)('%s 不把有错误的 Responses 整包拆成成功的拒答流', async (downstream) => {
  const { raw, log, paths } = await harness.replay({
    downstream, platform: 'openai', stream: true, expectedStatus: 502,
    upstream: { ...filtered.responses, status: 'failed', error: { message: 'interrupted' }, usage: counts(false).responses },
  });
  expect(paths).toEqual(['/v1/responses']);
  expect(log).toMatchObject({ status: 'failed', ...counts(false).log });
  expect(raw).not.toMatch(/message_stop|\[DONE\]|"finish_reason":"stop"/);
});

it.each(modes)('Messages 保留同一 Chat 回复的正文、拒答和工具顺序 %s', async (mode) => {
  const fields = { content: '开头', refusal, tool_calls: [{ id: 'a', type: 'function', function: { name: 'read', arguments: '{}' } }] };
  const { raw } = await replay('messages', 'chat', mode, mode === 'stream' ? [chat(fields, 'tool_calls')]
    : { choices: [{ message: fields, finish_reason: 'tool_calls' }] });
  const blocks = mode === 'json' ? JSON.parse(raw).content : sseData(raw).flatMap((e) => e.content_block ?? e.delta ?? []);
  expect(blocks.map((part: { text?: string; name?: string }) => part.text || part.name).join('')).toBe('开头' + refusal + 'read');
});

it.each(['chat', 'responses', 'messages', 'gemini'] as const)('%s 将拒答和残缺的工具参数一起收到时不能宣告成功', async (downstream) => {
  const tool_calls = [{ id: 'a', type: 'function', function: { name: 'read', arguments: '{"q":' } }];
  const { raw, log } = await harness.replay({
    downstream, platform: downstream === 'gemini' ? 'new-api' : 'gemini', stream: true,
    expectedStatus: downstream === 'responses' ? 200 : 502,
    upstream: { choices: [{ message: { refusal, tool_calls }, finish_reason: 'content_filter' }], usage: counts(false).chat },
  });
  expect(log).toMatchObject({ status: 'failed', ...counts(false).log });
  expect(raw).not.toMatch(/message_stop|response\.completed|"finishReason":"STOP"|"finish_reason":"stop"/);
});

it.each(['chat', 'messages', 'gemini'] as const)('%s 只按顺序补发 Responses 终帧新增的拒答与正文', async (downstream) => {
  const first = message([{ type: 'output_text', text: '已有' }]);
  const tool = { type: 'function_call', id: 'fc_a', call_id: 'a', name: 'read', arguments: '{}' };
  const last = message([declined, { type: 'output_text', text: '新增' }], 'msg_2');
  const { raw, log } = await replay(downstream, 'responses', 'stream', [
    { type: 'response.output_text.delta', ...pos, delta: '已有' },
    { type: 'response.output_item.done', output_index: 1, item: tool },
    completed([first, tool, last]),
  ]);
  expect(log.status).toBe('success');
  expect(raw.match(/已有|read|不能不能|新增/g)).toEqual(['已有', 'read', declined.refusal, '新增']);
});
