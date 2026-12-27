import { Headers } from 'undici';
import { expect, it, vi } from 'vitest';
import { decideOriginalResponse } from './originalResponse.js';
import { BoundedBytes, createOriginalStreamObserver, ORIGINAL_EVENT_LIMIT } from './originalStreamObserver.js';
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
    failure: expect.stringContaining('observation stopped'), parsedUsage: { promptTokens: 5 }, upstreamUsagePresent: true,
  });
  expect(onPayload).toHaveBeenCalledTimes(1);
});

it('提交前的前缀与观察器各有独立上限，多事件可以共用超过上限的传输块', () => {
  const pending = new BoundedBytes();
  const full = Buffer.alloc(ORIGINAL_EVENT_LIMIT, 65);
  expect(pending.append(full)).toBe(true);
  expect(pending.append(Buffer.of(66))).toBe(false);
  expect(pending.take().equals(full)).toBe(true);
  expect(pending.size).toBe(0);
  const observer = createOriginalStreamObserver('chat');
  observer.push(Buffer.from((': ' + 'x'.repeat(8192) + '\n\n').repeat(50) + 'data: [DONE]'));
  expect(observer.finish().failure).toBeUndefined();
});

it('Chat 角色和注释留在首段，空内容规则在提交前生效', () => {
  withConfig({ proxyEmptyContentFailEnabled: true });
  const observer = createOriginalStreamObserver('chat');
  observer.push(Buffer.from(': keepalive\n\ndata: {"choices":[{"delta":{"role":"assistant"}}]}\n\n'));
  expect(observer.ready).toBe(false);
  observer.push(Buffer.from('data: [DONE]\n\n'));
  expect(observer.finish()).toMatchObject({ empty: true, failure: 'Upstream returned empty content' });
});

it('原生 Messages 未闭合的工具输入沿用转换器的结束判断', () => {
  const observer = createOriginalStreamObserver('messages');
  observer.push(Buffer.from('data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","input":{}}}\n\n'
    + 'data: {"type":"message_stop"}\n\n'));
  expect(observer.finish().failure).toContain('Incomplete upstream tool input');
});

it('Gemini 数组按字节切分，最后一帧报告的用量可以小于先前值', () => {
  const observer = createOriginalStreamObserver('gemini', true);
  const raw = ' [ {"usageMetadata":{"promptTokenCount":8}},\n{"candidates":[{"finishReason":"STOP"}],'
    + '"text":"a]雪,\\\"[b","usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":1,"totalTokenCount":4}} ] ';
  for (const byte of Buffer.from(raw)) observer.push(Buffer.of(byte));
  expect(observer.finish()).toMatchObject({ failure: undefined, parsedUsage: { totalTokens: 4, promptTokens: 3 } });
});

it('Responses 使用终止事件的用量，忽略非终止事件同名字段', () => {
  const observer = createOriginalStreamObserver('responses');
  observer.push(Buffer.from('data: {"type":"response.created","response":{"usage":{"input_tokens":80}}}\r\n\r\n'
    + 'data: {"type":"response.completed","response":{"usage":{"input_tokens":3,"output_tokens":1}}}\r\n\r\n'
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
