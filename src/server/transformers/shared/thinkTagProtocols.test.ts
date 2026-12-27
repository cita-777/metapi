import { describe, expect, it } from 'vitest';
import { anthropicMessagesStream } from '../anthropic/messages/streamBridge.js';
import { openAiChatStream } from '../openai/chat/streamBridge.js';
import { openAiResponsesStream } from '../openai/responses/streamBridge.js';
import {
  completeResponsesStream, createOpenAiResponsesAggregateState, serializeConvertedResponsesEvents,
} from '../openai/responses/aggregator.js';
import { anthropicMessagesResponseBridge } from '../anthropic/messages/responseBridge.js';
import { serializeNormalizedFinalToGemini, streamCompatibleGemini } from '../gemini/generate-content/compatibility.js';
import { createChatProxyStreamSession } from '../openai/chat/proxyStream.js';
import { openAiChatResponseBridge } from '../openai/chat/responseBridge.js';
import { createResponsesProxyStreamSession } from '../openai/responses/proxyStream.js';
import { openAiResponsesResponseBridge } from '../openai/responses/responseBridge.js';
import { normalizeUpstreamFinalResponse, pullSseEventsWithDone } from './normalized.js';

const protocols = ['Chat', 'Messages', 'Responses', 'Gemini'] as const;
type Protocol = typeof protocols[number];
type ChatText = { content?: string; reasoning_content?: string; reasoning_details?: unknown };
type Part = { text?: string; thought?: boolean; thinking?: string };
type Frame = {
  type?: string;
  error?: { message: string };
  choices?: { delta?: ChatText; message?: ChatText; finish_reason?: string }[];
  candidates?: { content: { parts: Part[] }; finishReason?: string }[];
  content?: Part[];
  delta?: Part | string;
  response?: Frame;
  output_text?: string;
  output?: { type: string; summary?: Part[] }[];
};
const model = 'MiniMax-M2.7';
const usage = {
  promptTokens: 3, completionTokens: 5, totalTokens: 8,
  cacheReadTokens: 0, cacheCreationTokens: 0, promptTokensIncludeCache: null,
};
const example = '示例\n```html\n<think>示例</think>\n```';
const missingOpen = '思考文字\n</think>\n\n回答';
const reasoning_details = [
  { type: 'reasoning.text', text: '思', signature: 'test-signature', id: 'part-1', index: 0 },
  { type: 'reasoning.encrypted', data: 'ZW5jcnlwdGVk', id: 'part-2', index: 1 },
  { text: ' 考 ' },
];

function final(protocol: Protocol, message: object) {
  const payload = { model, choices: [{ message, finish_reason: 'stop' }] };
  const raw = JSON.stringify(payload);
  if (protocol === 'Chat') {
    const bridge = openAiChatResponseBridge;
    return bridge.serializeFinal(bridge.normalizeFinal(payload, 'alias', raw), usage);
  }
  if (protocol === 'Messages') {
    const bridge = anthropicMessagesResponseBridge;
    return bridge.serializeFinal(bridge.normalizeFinal(payload, 'alias', raw), usage);
  }
  if (protocol === 'Responses') {
    const bridge = openAiResponsesResponseBridge;
    return bridge.serializeFinal({ normalized: bridge.normalizeFinal(payload, 'alias', raw), upstreamPayload: payload, usage });
  }
  return serializeNormalizedFinalToGemini({ normalized: normalizeUpstreamFinalResponse(payload, 'alias', raw), usage });
}

function parseFrames(lines: string[]): Frame[] {
  return pullSseEventsWithDone(lines.join('')).events
    .filter(({ data }) => data !== '[DONE]')
    .map(({ data }) => JSON.parse(data));
}

async function stream(
  protocol: Protocol, frames: object[], ending = 'finish', successfulUpstreamPath = '/v1/chat/completions',
): Promise<Frame[]> {
  const lines: string[] = [];
  const sse = frames.map((frame) => 'data: ' + JSON.stringify(frame) + '\n\n').join('')
    + (ending === 'done' ? 'data: [DONE]\n\n' : '');
  const reader = new Response(sse).body!.getReader();
  if (ending === 'readError') {
    const read = reader.read.bind(reader);
    reader.read = async () => {
      const chunk = await read();
      if (chunk.done) throw new Error('interrupted');
      return chunk;
    };
  }
  const input = {
    modelName: 'alias', successfulUpstreamPath,
    writeLines: (next: string[]) => lines.push(...next), writeRaw: (line: string) => lines.push(line),
  };
  if (protocol === 'Gemini') {
    const output: Frame[] = [];
    const result = streamCompatibleGemini({
      model: input.modelName, reader, onPayload() {}, usage: () => usage, write: (payload) => output.push(payload),
      onUpstreamError: (message) => output.push({ error: { message } }),
    });
    if (['error', 'eof', 'readError'].includes(ending)) {
      await expect(result).rejects.toThrow(ending === 'eof' ? 'Incomplete upstream stream' : 'interrupted');
    } else await result;
    return output;
  }
  const session = protocol === 'Responses'
    ? createResponsesProxyStreamSession({ ...input, getUsage: () => usage })
    : createChatProxyStreamSession({ ...input, downstreamFormat: protocol === 'Chat' ? 'openai' : 'claude' });
  const result = session.run(reader, { end() {} });
  if (ending === 'readError') await expect(result).rejects.toThrow('interrupted');
  else await result;
  return parseFrames(lines);
}

// 只读客户端看到的增量或整包，不把 Responses 累计快照再拼一次。
function collect(protocol: Protocol, frames: Frame[], streaming: boolean) {
  let content = '';
  let reasoning = '';
  for (const frame of frames) {
    if (protocol === 'Chat') {
      const fields = frame.choices?.[0]?.[streaming ? 'delta' : 'message'];
      content += fields?.content ?? '';
      reasoning += fields?.reasoning_content ?? '';
    } else if (protocol === 'Messages') {
      const blocks = streaming && typeof frame.delta === 'object' ? [frame.delta] : frame.content;
      for (const block of blocks ?? []) {
        content += block?.text ?? '';
        reasoning += block?.thinking ?? '';
      }
    } else if (protocol === 'Gemini') {
      for (const part of frame.candidates?.[0].content.parts ?? []) {
        if (part.thought) reasoning += part.text;
        else content += part.text ?? '';
      }
    } else if (streaming) {
      if (frame.type === 'response.output_text.delta') content += frame.delta;
      if (frame.type === 'response.reasoning_summary_text.delta') reasoning += frame.delta;
    } else {
      content += frame.output_text;
      for (const item of frame.output ?? []) {
        if (item.type === 'reasoning') reasoning += item.summary?.map((part) => part.text).join('') ?? '';
      }
    }
  }
  return { content, reasoning };
}

const sources = [
  {
    upstream: 'Chat', path: '/v1/chat/completions',
    frame: (content: string) => ({ choices: [{ delta: { content } }] }),
    end: { choices: [{ delta: {}, finish_reason: 'stop' }] },
  },
  {
    upstream: 'Messages', path: '/v1/messages',
    frame: (text: string) => ({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text } }),
    end: { type: 'message_stop' },
  },
  {
    upstream: 'Responses', path: '/v1/responses',
    frame: (delta: string) => ({ type: 'response.output_text.delta', output_index: 0, delta }),
    end: { type: 'response.completed', response: { status: 'completed' } },
  },
  {
    upstream: 'Gemini', path: '/v1beta/models/test:streamGenerateContent',
    frame: (text: string) => ({ candidates: [{ content: { parts: [{ text }] } }] }),
    end: { candidates: [{ finishReason: 'STOP' }] },
  },
];

describe.each(protocols)('%s 下游的独立开始标签', (protocol) => {
  it.each(sources.flatMap((source) => [
    { ...source, name: '无前导帧', prefix: '' },
    { ...source, name: '前置空白帧', prefix: ' \n' },
  ]))('$upstream 上游，$name', async ({ upstream, path, frame, end, prefix }) => {
    const chunks = [prefix, '<think>', '计划\n', '</think>回答'].filter(Boolean);
    const output = await stream(protocol, [...chunks.map((text) => frame(text)), end], 'finish', path);
    // 原生 Messages 和 Responses 直通，Gemini 在这里走兼容转换。
    const passthrough = upstream === protocol && (protocol === 'Messages' || protocol === 'Responses');
    expect(collect(protocol, output, true)).toEqual(passthrough
      ? { content: chunks.join(''), reasoning: '' }
      : { content: prefix + '回答', reasoning: '计划\n' });
  });
});

describe.each(protocols)('%s 下游的 Chat 思考内容', (protocol) => {
  const cases = [
    { name: '开头思考块', chunks: ['<think>计划\n</think>回答'], content: '回答', reasoning: '计划\n' },
    { name: '混合大小写的跨帧标签', chunks: ['<Th', 'INK>计', '划</THi', 'Nk>回答'], content: '回答', reasoning: '计划' },
    { name: '代码示例', chunks: example.split(''), content: example, reasoning: '' },
    { name: '推理后再次引用标签', chunks: ['<think>计划</think>', example], content: example, reasoning: '计划' },
    { name: '空思考块', chunks: ['<think>', '</think>'], content: '', reasoning: '' },
    { name: '残缺开头', chunks: ['<th'], content: '<th', reasoning: '' },
    { name: '残缺结尾', chunks: ['<think>计划</thi'], content: '', reasoning: '计划</thi' },
    { name: '只有结束标签时保留正文', chunks: missingOpen.split(''), content: missingOpen, reasoning: '' },
    { name: '分离推理', chunks: ['回答'], fields: { reasoning_details }, content: '回答', reasoning: '思 考 ' },
    { name: '直接推理优先', chunks: ['回答'], fields: { reasoning_details, reasoning_content: '计划' }, content: '回答', reasoning: '计划' },
    { name: '推理与正文相同', chunks: ['<think>好</think>好'], content: '好', reasoning: '好' },
    { name: '相邻增量有相同字符', chunks: ['<think>想', '想法</think>答', '答案'], content: '答答案', reasoning: '想想法' },
  ];
  it.each(cases)('整包 $name', ({ chunks, content, reasoning, fields }) => {
    const payload: Frame = final(protocol, { content: chunks.join(''), ...fields });
    if (protocol === 'Chat' && fields) {
      expect(payload.choices?.[0].message?.reasoning_details).toStrictEqual(fields.reasoning_details);
    }
    expect(collect(protocol, [payload], false)).toEqual({ content, reasoning });
  });
  it.each(cases)('流式 $name', async ({ chunks, content, reasoning, fields }) => {
    const frames: object[] = chunks.map((text, i) => ({
      ...(i === 0 ? { model } : {}),
      choices: [{ delta: { content: text, ...fields } }],
    }));
    frames.push({ choices: [{ delta: {}, finish_reason: 'stop' }], usage: { total_tokens: 8 } });
    const output = await stream(protocol, frames);
    if (protocol === 'Chat' && fields) {
      expect(output[0].choices?.[0].delta?.reasoning_details).toStrictEqual(fields.reasoning_details);
    }
    expect(collect(protocol, output, true)).toEqual({ content, reasoning });
    if (protocol === 'Responses') {
      const response = output.at(-1)!.response!;
      expect(collect(protocol, [response], false)).toEqual({ content, reasoning });
      if (content && reasoning) expect(response.output?.map((item) => item.type)).toEqual(['reasoning', 'message']);
    }
  });

  it('整包的分段文本只在回答开头识别一次', () => {
    const content = ['<th', 'ink>计划', '</think>', '<think>示例</think>'].map((text) => ({ type: 'text', text }));
    expect(collect(protocol, [final(protocol, { content })], false)).toEqual({
      content: '<think>示例</think>', reasoning: '计划',
    });
  });

  it('整包正文与独立推理字段相同时两者都保留', () => {
    const payload = final(protocol, { content: '好', reasoning_content: '好' });
    expect(collect(protocol, [payload], false)).toEqual({ content: '好', reasoning: '好' });
  });

  it('流式增量继续过滤独立推理字段的回显', async () => {
    const delta = { content: '好', reasoning_content: '好' };
    const output = await stream(protocol, [{ choices: [{ delta, finish_reason: 'stop' }] }]);
    expect(collect(protocol, output, true)).toEqual({ content: '', reasoning: '好' });
  });

  it.each(['same', 'done', 'eof', 'error', 'readError'])('没有独立结束帧时交付暂存字符一次 %s', async (ending) => {
    const frames: object[] = [{ choices: [{ delta: { content: '<th' }, finish_reason: ending === 'same' ? 'length' : null }] }];
    if (ending === 'error') frames.push({ type: 'error', error: { message: 'interrupted' } });
    const output = await stream(protocol, frames, ending);
    expect(collect(protocol, output, true)).toEqual({ content: '<th', reasoning: '' });
    if (ending === 'error' || ending === 'readError') {
      expect(output.some((event) => event.type === 'message_stop' || event.type === 'response.completed'
        || event.choices?.[0]?.finish_reason === 'stop' || event.candidates?.[0].finishReason)).toBe(false);
    }
  });
});

it.each(['Responses', 'Messages', 'Gemini'] as const)('%s 只组装首个 choice 的跨帧标签', async (protocol) => {
  const output = await stream(protocol, [
    { choices: [{ index: 0, delta: { content: '<thi' } }, { index: 1, delta: { content: '其他' } }] },
    { choices: [{ index: 1, delta: { content: '内容' }, finish_reason: 'stop' }] },
    { choices: [{ index: 0, delta: { content: 'nk>思考</think>回答' }, finish_reason: 'stop' }] },
  ]);
  expect(collect(protocol, output, true)).toEqual({ content: '回答', reasoning: '思考' });
});

it('Gemini 在上游错误帧前交付暂存的正文', async () => {
  const output = await stream('Gemini', [
    { choices: [{ delta: { content: '<th' } }] },
    { type: 'error', error: { message: 'interrupted' } },
  ], 'error');
  expect(output).toMatchObject([
    { candidates: [{ content: { parts: [{ text: '<th' }] } }] },
    { error: { message: 'interrupted' } },
  ]);
});

describe.each([
  { ending: 'message_stop', tail: [{ type: 'message_stop' }] },
  { ending: 'message_delta', tail: [{ type: 'message_delta', delta: { stop_reason: 'end_turn' } }, { type: 'message_stop' }] },
  { ending: 'eof', tail: [] },
  { ending: 'error', tail: [{ type: 'error', error: { message: 'interrupted' } }] },
])('Messages 转 Responses，$ending', ({ ending, tail }) => {
  const { frame, path } = sources.find(({ upstream }) => upstream === 'Messages')!;
  async function check(frames: object[], expected: { content: string; reasoning: string }) {
    const output = await stream('Responses', [...frames, ...tail], ending, path);
    expect.soft(collect('Responses', output, true)).toEqual(expected);
    // EOF 缺少 message_stop，只检查已交付的增量。
    if (ending === 'eof') return;
    expect(output.at(-1)?.type).toBe(ending === 'error' ? 'response.failed' : 'response.completed');
    expect(collect('Responses', [output.at(-1)!.response!], false)).toEqual(expected);
  }

  it.each([
    { chunks: ['Hel', 'lo wor', 'rld'], text: 'Hello worrld' },
    { chunks: ['1', '10', '0 yuan'], text: '1100 yuan' },
    { chunks: ['a book', 'keeper'], text: 'a bookkeeper' },
    { chunks: ['谢', '谢谢你'], text: '谢谢谢你' },
    { chunks: ['x', 'x', 'x'], text: 'xxx' },
    { chunks: ['abcdefghijklmnopqrstuvwxyz', 'abcdefghijklmnopqrstuvwxyz'], text: 'abcdefghijklmnopqrstuvwxyz'.repeat(2) },
  ])('正文和推理逐字保留相邻增量 $text', async ({ chunks, text }) => {
    await check([
      ...chunks.map((thinking) => ({ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking } })),
      ...chunks.map((text) => ({ type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text } })),
    ], { content: text, reasoning: text });
  });

  it('保留暂存结束标签前重复的字符', async () => {
    await check([frame('<think>'), frame('<</thi')], { content: '', reasoning: '<</thi' });
  });
});

it('Gemini 转 Responses 时逐字保留思考和正文里的重复字符', async () => {
  const { path, end } = sources.find(({ upstream }) => upstream === 'Gemini')!;
  const output = await stream('Responses', [
    ...['谢', '谢谢你'].map((text) => ({ candidates: [{ content: { parts: [{ thought: true, text }, { text }] } }] })),
    end,
  ], 'finish', path);
  const expected = { content: '谢谢谢你', reasoning: '谢谢谢你' };
  expect(collect('Responses', output, true)).toEqual(expected);
  expect(collect('Responses', [output.at(-1)!.response!], false)).toEqual(expected);
});

it.each(protocols)('Responses 转 %s 时逐字保留推理增量，完成快照不重复输出', async (protocol) => {
  const position = { output_index: 0, item_id: 'rs_1', summary_index: 0 };
  const text = '1100 yuan';
  const item = { type: 'reasoning', id: position.item_id, summary: [{ type: 'summary_text', text }] };
  const output = await stream(protocol, [
    ...['1', '10', '0 yuan'].map((delta) => ({ type: 'response.reasoning_summary_text.delta', ...position, delta })),
    { type: 'response.reasoning_summary_text.done', ...position, text },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: { status: 'completed', output: [item] } },
  ], 'finish', '/v1/responses');
  expect(collect(protocol, output, true)).toEqual({ content: '', reasoning: text });
});

it('原生 Responses 中断时不重复已直通的残缺标签', async () => {
  const output = await stream('Responses', [
    { type: 'response.output_text.delta', output_index: 0, delta: '<th' },
    { type: 'response.failed', response: { status: 'failed' } },
  ]);
  expect(collect('Responses', output, true)).toEqual({ content: '<th', reasoning: '' });
});

it.each(['Chat', 'Messages', 'Responses'] as const)('%s 独立序列化结束时也交还暂存字符', (protocol) => {
  const payload = { choices: [{ delta: { content: '<th' } }] };
  const lines: string[] = [];
  if (protocol === 'Responses') {
    const state = createOpenAiResponsesAggregateState('test');
    const streamContext = openAiResponsesStream.createContext('test');
    const event = openAiResponsesStream.normalizeEvent(payload, streamContext, 'test');
    lines.push(...serializeConvertedResponsesEvents({ state, streamContext, event, usage }));
    lines.push(...completeResponsesStream(state, streamContext, usage));
  } else {
    const bridge = protocol === 'Chat' ? openAiChatStream : anthropicMessagesStream;
    const ctx = bridge.createContext('test');
    const downstream = anthropicMessagesStream.createDownstreamContext();
    const event = bridge.normalizeEvent(payload, ctx, 'test');
    lines.push(...bridge.serializeEvent(event, ctx, downstream), ...bridge.serializeDone(ctx, downstream));
  }
  const frames = parseFrames(lines);
  expect(collect(protocol, frames, true)).toEqual({ content: '<th', reasoning: '' });
});
