import { Headers } from 'undici';
import { expect, it, vi } from 'vitest';
import { decideOriginalResponse } from './originalResponse.js';
import { BoundedBytes, createOriginalStreamObserver, ORIGINAL_EVENT_LIMIT, ORIGINAL_PREFIX_LIMIT } from './originalStreamObserver.js';
import { withConfig } from '../test-fixtures/withConfig.js';

const selected = { site: { preserveOriginalContent: true }, account: { extraConfig: '{"credentialMode":"apikey"}', accessToken: null } };
const base = {
  selected, upstreamPath: '/responses', downstreamPath: '/v1/responses', shape: 'sse' as const,
  upstream: { ok: true, headers: new Headers({ 'content-type': 'text/event-stream', 'openai-processing-ms': '1' }) },
};

it.each([
  [{ selected: { ...selected, site: {} } }, 'disabled'],
  [{ selected: { ...selected, account: { ...selected.account, oauthProvider: 'codex' } } }, 'credentials'],
  [{ session: true }, 'session'],
  [{ upstreamPath: '/v1/chat/completions' }, 'protocol'],
  [{ downstreamPath: '/v1/responses/compact' }, 'protocol'],
  [{ downstreamPath: '/v1/messages', upstreamPath: '/v1/messages/count_tokens' }, 'protocol'],
  [{ downstreamPath: '/v1internal:generateContent', upstreamPath: '/v1beta/models/test:generateContent' }, 'protocol'],
  [{ upstream: { ...base.upstream, ok: false } }, 'status'],
  [{ shape: 'json' }, 'shape'],
  [{ shape: 'array', upstream: { ok: true, headers: new Headers({ 'content-type': 'application/json' }) } }, 'shape'],
  [{ downstreamPath: '/v1/messages/count_tokens', upstreamPath: '/v1/messages/count_tokens' }, 'shape'],
  [{ upstream: { ok: true, headers: new Headers({ 'content-type': 'text/event-stream', connection: 'Content-Type' }) } }, 'shape'],
] as const)('原样响应不适用时返回固定原因 %s', (overrides, mode) => {
  expect(decideOriginalResponse({ ...base, ...overrides })).toEqual({ mode });
});

it('允许的头按协议选择', () => {
  expect(decideOriginalResponse(base)).toMatchObject({
    mode: 'original', protocol: 'responses', headers: { 'openai-processing-ms': '1' },
  });
});

it('按字节切分仍能读取多行、无尾部分隔的终止帧，并通知会话层', () => {
  const onPayload = vi.fn();
  const observer = createOriginalStreamObserver('responses', false, onPayload);
  const body = ': ignore\r\n\r\nid: a\r\n\r\nevent: b\r\n\r\nevent: response.completed\r\n'
    + 'data: {"type":"response.completed","response":{"id":"resp_a","model":"雪",\r\ndata: "usage":{"input_tokens":1,"output_tokens":2}}}';
  for (const byte of Buffer.from(body)) observer.push(Buffer.of(byte));
  expect(observer.finish()).toMatchObject({ failure: undefined, parsedUsage: { totalTokens: 3 } });
  expect(onPayload).toHaveBeenCalledExactlyOnceWith({ type: 'response.completed', response: {
    id: 'resp_a', model: '雪', usage: { input_tokens: 1, output_tokens: 2 },
  } });
});

it('观察异常停用解析、保留已观察用量，后续输入不再调用观察器', () => {
  const onPayload = vi.fn(() => { throw new Error('observer'); });
  const observer = createOriginalStreamObserver('chat', false, onPayload);
  observer.push(Buffer.from('data: {"usage":{"prompt_tokens":5}}\n\n'));
  observer.push(Buffer.from('data: {"usage":{"prompt_tokens":100}}\n\n'));
  expect(observer.finish()).toMatchObject({
    failure: undefined, unconfirmed: expect.stringContaining('观察异常'), parsedUsage: { promptTokens: 5 }, upstreamUsagePresent: true,
  });
  expect(onPayload).toHaveBeenCalledTimes(1);
});

it.each([
  { x_groq: { usage: { prompt_tokens: 20, completion_tokens: 5 } }, choices: [] },
  { choices: [{ index: 0, delta: {}, finish_reason: 'stop', usage: { prompt_tokens: 20, completion_tokens: 5 } }] },
])('Chat 原文转发和转换都能读取服务商的结束回执 %j', (frame) => {
  const observer = createOriginalStreamObserver('chat');
  observer.push(Buffer.from('data: ' + JSON.stringify(frame) + '\n\ndata: [DONE]\n\n'));
  expect(observer.finish()).toMatchObject({ upstreamUsagePresent: true, parsedUsage: { totalTokens: 25 } });
});

it('提交前的前缀与观察器各有独立上限，多事件可以共用超过上限的传输块', () => {
  const pending = new BoundedBytes();
  const full = Buffer.alloc(ORIGINAL_PREFIX_LIMIT, 65);
  expect(pending.append(full)).toBe(true);
  expect(pending.append(Buffer.of(66))).toBe(false);
  expect(pending.take().equals(full)).toBe(true);
  expect(pending.size).toBe(0);
  const observer = createOriginalStreamObserver('chat');
  observer.push(Buffer.from((': ' + 'x'.repeat(8192) + '\n\n').repeat(50) + 'data: [DONE]'));
  expect(observer.finish()).toMatchObject({ confirmed: true, failure: undefined });
});

it('Chat 角色和注释留在首段，空内容规则在提交前生效', () => {
  withConfig({ proxyEmptyContentFailEnabled: true });
  const observer = createOriginalStreamObserver('chat');
  observer.push(Buffer.from(': keepalive\n\ndata: {"choices":[{"delta":{"role":"assistant"}}]}\n\n'));
  expect(observer.ready).toBe(false);
  observer.push(Buffer.from('data: [DONE]\n\n'));
  expect(observer.finish()).toMatchObject({ empty: true, failure: 'Upstream returned empty content' });
});

it.each([null, 'unknown', 'error'])('Chat 新增候选未正常结束时不能沿用前一项的完成状态，finish_reason=%s', (reason) => {
  const observer = createOriginalStreamObserver('chat');
  observer.push(Buffer.from('data: {"choices":[{"index":1,"delta":{"content":"a"},"finish_reason":"stop"}]}\n\n'));
  observer.push(Buffer.from('data: ' + JSON.stringify({ choices: [{ index: 0, finish_reason: reason }] }) + '\n\n'));
  expect(observer.finish().failure).toBeTruthy();
});

it('Chat 超过 1024 个不同候选后不再确认完成，仍可读取后续用量', () => {
  const observer = createOriginalStreamObserver('chat');
  const choices = Array.from({ length: 1025 }, (_, index) => ({ index, delta: { content: 'x' }, finish_reason: 'stop' }));
  observer.push(Buffer.from('data: ' + JSON.stringify({ choices }) + '\n\ndata: {"usage":{"prompt_tokens":3}}\n\ndata: [DONE]\n\n'));
  expect(observer.finish()).toMatchObject({
    confirmed: false, unconfirmed: expect.stringContaining('候选'), parsedUsage: { promptTokens: 3 },
  });
});

it('中断时未定界的 Responses 尾帧只提供用量，不确认完成或更新续接 ID', () => {
  const onPayload = vi.fn();
  const observer = createOriginalStreamObserver('responses', false, onPayload);
  observer.push(Buffer.from('data: {"type":"response.completed","response":{"id":"resp_tail","usage":{"output_tokens":2}}}\n'));
  expect(observer.finish({ interrupted: true })).toMatchObject({
    confirmed: false, upstreamUsagePresent: true, parsedUsage: { completionTokens: 2 },
  });
  expect(onPayload).not.toHaveBeenCalled();
});

it('Responses 的 incomplete 仍是独立终态', () => {
  const observer = createOriginalStreamObserver('responses');
  observer.push(Buffer.from('data: {"type":"response.incomplete","response":{"status":"incomplete"}}\n\n'));
  expect(observer.finish()).toMatchObject({ confirmed: true, failure: undefined });
});

it('原生 Messages 未闭合的工具输入沿用转换器的结束判断', () => {
  const observer = createOriginalStreamObserver('messages');
  observer.push(Buffer.from('data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","input":{}}}\n\n'
    + 'data: {"type":"message_stop"}\n\n'));
  expect(observer.finish().failure).toContain('Incomplete upstream tool input');
});

it('Gemini 数组按字节切分，末帧下调输入时保留此前的思考、工具提示和缓存用量', () => {
  const observer = createOriginalStreamObserver('gemini', true);
  const raw = ' [ {"usageMetadata":{"promptTokenCount":8,"toolUsePromptTokenCount":1,"thoughtsTokenCount":2,'
    + '"cachedContentTokenCount":2}},\n{"candidates":[{"finishReason":"STOP"}],'
    + '"text":"a]雪,\\\"[b","usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":1,"totalTokenCount":4}} ] ';
  for (const byte of Buffer.from(raw)) observer.push(Buffer.of(byte));
  expect(observer.finish()).toMatchObject({
    failure: undefined, upstreamUsagePresent: true,
    parsedUsage: { promptTokens: 4, completionTokens: 3, totalTokens: 7, cacheReadTokens: 2, promptTokensIncludeCache: true },
  });
});

it('Responses 只用终止事件的回执，忽略非终止事件和回执内部的同名字段', () => {
  const observer = createOriginalStreamObserver('responses');
  observer.push(Buffer.from('data: {"type":"response.created","response":{"usage":{"input_tokens":80}}}\r\n\r\n'
    + 'data: {"type":"response.completed","response":{"usage":{"input_tokens":3,"output_tokens":1,"usage":{"total_tokens":999}}}}\r\n\r\n'
    + 'data: {"type":"future","usage":{"input_tokens":99}}\r\n\r\n'));
  expect(observer.finish()).toMatchObject({ failure: undefined, parsedUsage: { totalTokens: 4 } });
});

it('Messages 从起始、增量和失败事件读取用量，跳过未知事件中的数字', () => {
  const observer = createOriginalStreamObserver('messages');
  observer.push(Buffer.from('data: {"type":"message_start","message":{"usage":{"input_tokens":3}}}\n\n'
    + 'data: {"type":"future","usage":{"output_tokens":99}}\n\n'
    + 'event: error\ndata: {"type":"error","error":{"message":"incomplete"},"usage":{"output_tokens":1}}\n\n'));
  expect(observer.finish()).toMatchObject({ failure: 'incomplete', parsedUsage: { totalTokens: 4 } });
});

it.each(['[{"candidates":[{"finishReason":"STOP"}]}', '[{"candidates":'])(
  'Gemini 数组本身未闭合时保留上游失败 %s', (raw) => {
    const observer = createOriginalStreamObserver('gemini', true);
    observer.push(Buffer.from(raw));
    expect(observer.finish().failure).toBeTruthy();
  },
);

it.each([true, false])('Gemini 数组字符串内跨块的引号与连续反斜杠不截断元素，奇数转义 %s', (odd) => {
  const observer = createOriginalStreamObserver('gemini', true);
  const raw = JSON.stringify([{
    candidates: [{ content: { parts: [{ text: '\\'.repeat(4) + (odd ? '"],}[雪' : '') }] }, finishReason: 'STOP' }],
    usageMetadata: { promptTokenCount: 9 },
  }]);
  for (const byte of Buffer.from(raw)) observer.push(Buffer.of(byte));
  expect(observer.finish()).toMatchObject({ confirmed: true, parsedUsage: { promptTokens: 9 } });
});

it.each([
  ['{"value":"雪"}', true], ['{}', true], ['{"value":}', false], ['{"value":"unfinished', false],
] as const)('Messages 省略工具块结束事件时检查完整输入 %s', (args, confirmed) => {
  const observer = createOriginalStreamObserver('messages');
  observer.push(Buffer.from('data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","input":{}}}\n\n'));
  for (const part of args) {
    const delta = { type: 'input_json_delta', partial_json: part };
    observer.push(Buffer.from('data: ' + JSON.stringify({ type: 'content_block_delta', index: 0, delta }) + '\n\n'));
  }
  observer.push(Buffer.from('data: {"type":"message_stop"}\n\n'));
  const result = observer.finish();
  expect(result.confirmed).toBe(confirmed);
  if (!confirmed) expect(result.failure).toContain('Incomplete upstream tool input');
});

it.each([true, false])('工具参数本身超过上限后仍计量，显式关闭块 %s', (stop) => {
  const observer = createOriginalStreamObserver('messages');
  const delta = (part: string) => Buffer.from('data: ' + JSON.stringify({
    type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: part },
  }) + '\n\n');
  observer.push(Buffer.from('data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","input":{}}}\n\n'));
  observer.push(delta('{"text":"'));
  const size = 1024 * 1024;
  const part = delta('a'.repeat(size));
  for (let i = 0; i < ORIGINAL_EVENT_LIMIT; i += size) observer.push(part);
  observer.push(delta('"}'));
  if (stop) observer.push(Buffer.from('data: {"type":"content_block_stop","index":0}\n\n'));
  observer.push(Buffer.from('data: {"type":"message_delta","usage":{"output_tokens":9999}}\n\ndata: {"type":"message_stop"}\n\n'));
  expect(observer.finish()).toMatchObject({
    confirmed: stop, failure: undefined, parsedUsage: { completionTokens: 9999 },
    unconfirmed: stop ? undefined : expect.stringContaining('工具参数'),
  });
});

it('跳过超大帧后在同一块内恢复解析，后续明确的错误仍是上游失败', () => {
  const observer = createOriginalStreamObserver('chat');
  observer.push(Buffer.from('data: '));
  const part = Buffer.alloc(64 * 1024, 97);
  for (let i = 0; i < ORIGINAL_EVENT_LIMIT; i += part.length) observer.push(part);
  observer.push(Buffer.from('\r'));
  observer.push(Buffer.from('\n\r'));
  observer.push(Buffer.from('\nevent: error\ndata: {"error":{"message":"failed"},"usage":{"prompt_tokens":3}}\n\ndata: [DONE]\n\n'));
  expect(observer.finish()).toMatchObject({ failure: 'failed', confirmed: false, parsedUsage: { promptTokens: 3 } });
});
