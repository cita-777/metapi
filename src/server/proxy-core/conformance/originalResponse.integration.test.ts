import { clientRequest } from '../../../../test/fixtures/clients/index.mjs';
import { downstreamFormats, downstreamPath, sseData, useProxyConformance, type DownstreamFormat } from '../../test-fixtures/proxyConformance.js';
import { getRequiredRow, parseStoredJson } from '../../test-fixtures/tempDb.js';
import { eq } from 'drizzle-orm';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type ServerResponse } from 'node:http';
import { gzipSync } from 'node:zlib';
import { Readable } from 'node:stream';
import { afterAll, assert, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { withConfig } from '../../test-fixtures/withConfig.js';

const harness = useProxyConformance();
const model = 'fixture-model';
const platforms = { chat: 'new-api', messages: 'claude', responses: 'openai', gemini: 'gemini' };
const hash = (body: Buffer | string) => createHash('sha256').update(body).digest('hex');
const usage = { promptTokens: 3, completionTokens: 1, totalTokens: 4 };
const extension = '"id":"resp_fixture","model":"up-model","created":100,"foo":9007199254740993,"x":1.0,"x":1e3,"escape":"\\u96ea"';
const json = {
  chat: '{ ' + extension + ',"choices":[{"message":{"role":"assistant","content":"雪","tool_calls":[{"id":"a","function":{"name":"f","arguments":"{}"}}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}',
  responses: '{ ' + extension + ',"object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"雪","annotations":[{"type":"file_citation","file_id":"f"}]}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}',
  messages: '{ ' + extension + ',"type":"message","role":"assistant","content":[{"type":"thinking","thinking":"x","signature":"sig"},{"type":"text","text":"雪"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}',
  gemini: '{ ' + extension + ',"candidates":[{"content":{"parts":[{"text":"雪","thoughtSignature":"sig"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":1,"totalTokenCount":4}}',
};
const prelude = ': ping\r\n\r\nid: 17\r\n\r\nevent: ignored\r\n\r\nevent: future\r\ndata: {"text":"雪",\r\ndata: ' + extension + '}\r\n\r\n';
const firstMessage = 'event: message_start\r\ndata: {"type":"message_start","message":{"id":"msg_a","usage":{"input_tokens":3,"output_tokens":0}}}\r\n\r\n';
const streams = {
  chat: 'data: {"choices":[{"delta":{"content":"雪"},"finish_reason":"stop"}]}\r\n\r\ndata: {"choices":[],\r\ndata: "usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}\r\n\r\ndata: [DONE]',
  responses: 'event: response.completed\r\ndata: {"type":"response.completed",\r\ndata: "response":' + json.responses + '}',
  messages: firstMessage + 'event: message_delta\r\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},\r\ndata: "usage":{"output_tokens":1}}\r\n\r\nevent: message_stop\r\ndata: {"type":"message_stop"}',
  gemini: 'data: {"usageMetadata":{"promptTokenCount":1,"totalTokenCount":1}}\r\n\r\ndata: ' + json.gemini,
};

let url: string;
let requests = 0;
let respond: (res: ServerResponse, attempt: number, body: string) => void;
const server = createServer((req, res) => {
  if (req.method !== 'POST') {
    req.resume();
    res.setHeader('content-type', 'application/json');
    if (req.url?.endsWith('/api/pricing')) {
      return res.end(JSON.stringify({ data: [{ model_name: 'up-model', model_ratio: 1, completion_ratio: 1 }] }));
    }
    return res.end('{"data":[]}');
  }
  let body = '';
  req.setEncoding('utf8');
  req.on('data', (chunk) => { body += chunk; });
  req.once('end', () => respond(res, ++requests, body));
});
beforeAll(async () => {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Missing fixture address');
  url = 'http://127.0.0.1:' + address.port;
});
beforeEach(() => { requests = 0; });
afterAll(async () => {
  server.closeAllConnections();
  server.close();
  await once(server, 'close');
});

function fixture(format: DownstreamFormat, preserveOriginalContent = true, count = 1) {
  const channel = { url, sourceModel: 'up-model', preserveOriginalContent };
  return harness.fixture(platforms[format], Array.from({ length: count }, (_, i) => i ? { ...channel, url: url + '/backup' } : channel), model);
}

const sessionId = '00000000-0000-4000-8000-000000000002';
const sessionBody = { metadata: { user_id: 'user_' + 'b'.repeat(64) + '_account__session_' + sessionId } };

async function stickySession(f: Awaited<ReturnType<typeof fixture>>) {
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const sticky = proxyChannelCoordinator.buildStickySessionKey({
    clientKind: 'claude_code', sessionId, requestedModel: model, downstreamPath: '/v1/messages', downstreamApiKeyId: f.key.id,
  });
  return { proxyChannelCoordinator, sticky };
}

async function expectSticky(f: Awaited<ReturnType<typeof fixture>>) {
  const { proxyChannelCoordinator, sticky } = await stickySession(f);
  await vi.waitFor(() => expect(proxyChannelCoordinator.getStickyChannelId(sticky)).toBe(f.channelIds[0]));
}

async function readSsePrefix(reader: ReadableStreamDefaultReader<Uint8Array>, bytes?: number) {
  let prefix = Buffer.alloc(0);
  while (bytes === undefined ? !prefix.includes('\n\n') && !prefix.includes('\r\n\r\n') : prefix.length < bytes) {
    const { value, done } = await reader.read();
    if (done) break;
    prefix = Buffer.concat([prefix, value]);
  }
  return prefix;
}

const contentType = (sse: boolean) => (sse ? 'text/event-stream' : 'application/json') + '; charset=UTF-8; v=1';
function writeHeaders(res: ServerResponse, sse: boolean) {
  res.writeHead(201, {
    'content-type': contentType(sse), 'x-request-id': 'fixture-ok', 'request-id': 'msg-ok',
    'x-ratelimit-remaining-requests': '13', 'anthropic-ratelimit-requests-remaining': '14',
    connection: 'keep-alive, OpenAI-Processing-Ms', 'openai-processing-ms': '9',
    'set-cookie': 'fixture', server: 'fixture', via: 'fixture', 'access-control-allow-origin': 'fixture', 'cf-ray': 'fixture',
  });
}

it.each(downstreamFormats)('%s 混合行尾和多行 data 逐字节透传，旁路仍能确认结束和用量', async (format) => {
  const f = await fixture(format);
  // 首字节探测会重新封装响应。交给转发层时就记下正文，clone 会替换原响应的 body。
  const firstByte = await import('../firstByteTimeout.js');
  const { fetchWithObservedFirstByte } = firstByte;
  type Upstream = Awaited<ReturnType<typeof fetchWithObservedFirstByte>>;
  const dispatched: { response: Upstream; body: Upstream['body'] }[] = [];
  using dispatch = vi.spyOn(firstByte, 'fetchWithObservedFirstByte');
  dispatch.mockImplementation(async (...args) => {
    const response = await fetchWithObservedFirstByte(...args);
    dispatched.push({ response, body: response.body });
    return response;
  });
  using reader = vi.spyOn(await import('../executors/types.js'), 'getRuntimeResponseReader');
  using clone = vi.spyOn((await import('undici')).Response.prototype, 'clone');
  using tee = vi.spyOn(ReadableStream.prototype, 'tee');
  let index = 0;
  const body = Buffer.from((prelude + streams[format] + '\r\n\r\n')
    .replace(/\r\n/g, () => ['\r', '\r', '\r\n', '\n'][index++ % 4]));
  respond = async (res) => {
    writeHeaders(res, true);
    for (const byte of body) await new Promise<void>((resolve) => res.write(Buffer.of(byte), () => resolve()));
    res.end();
  };
  const response = await harness.send(format, model, f.key.key, true);
  expect(Buffer.from(await response.arrayBuffer())).toEqual(body);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: true });
  expect(dispatched).toHaveLength(1);
  const [upstream] = dispatched;
  expect(reader).toHaveBeenCalledOnce();
  expect(reader.mock.calls[0][0] === upstream.response, '转发应直接读取派发返回的响应').toBe(true);
  // Undici 发起请求时也可能拆分请求体，只检查本次上游响应及其正文。
  expect(clone.mock.contexts).not.toContain(upstream.response);
  expect(tee.mock.contexts).not.toContain(upstream.body);
});

for (const stream of [false, true]) {
  it.each(downstreamFormats)('%s ' + (stream ? '逐字节 SSE' : 'gzip JSON') + ' 保留解码后的字节、状态、允许的头且只结算一次', async (format) => {
    const f = await fixture(format);
    const body = Buffer.from(stream ? prelude + streams[format] : ' \r\n' + json[format] + '\n ');
    respond = async (res) => {
      if (!stream) res.setHeader('content-encoding', 'gzip');
      writeHeaders(res, stream);
      if (!stream) return res.end(gzipSync(body));
      for (const byte of body) {
        if (res.destroyed) return;
        await new Promise<void>((resolve) => res.write(Buffer.of(byte), () => resolve()));
      }
      res.end();
    };
    const response = await harness.send(format, model, f.key.key, stream);
    const bytes = Buffer.from(await response.arrayBuffer());
    expect(hash(bytes), bytes.toString()).toBe(hash(body));
    expect(response.status).toBe(201);
    expect(response.headers.get('content-type')).toBe(contentType(stream));
    expect(response.headers.get('x-request-id')).toBe('fixture-ok');
    expect(response.headers.get('request-id')).toBe(format === 'messages' ? 'msg-ok' : null);
    expect(response.headers.get('x-ratelimit-remaining-requests')).toBe(['chat', 'responses'].includes(format) ? '13' : null);
    expect(response.headers.get('anthropic-ratelimit-requests-remaining')).toBe(format === 'messages' ? '14' : null);
    for (const header of ['content-encoding', 'openai-processing-ms', 'set-cookie', 'server', 'via', 'access-control-allow-origin', 'cf-ray']) {
      expect(response.headers.get(header)).toBeNull();
    }
    expect(requests).toBe(1);
    await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream });
  });

  it.each(downstreamFormats)('%s 关闭时沿用原' + (stream ? '流式' : '非流式') + '响应', async (format) => {
    using clock = vi.spyOn(Date, 'now');
    clock.mockReturnValue(1_700_000_000_000);
    const f = await fixture(format, false);
    respond = (res) => {
      writeHeaders(res, stream);
      res.end(stream ? prelude + streams[format] + '\r\n\r\n' : json[format]);
    };
    const response = await harness.send(format, model, f.key.key, stream);
    const raw = await response.text();
    const headers = Object.fromEntries([...response.headers].filter(([key]) => key !== 'date'));
    expect({ status: response.status, headers, sha256: hash(raw) }).toMatchSnapshot();
    await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
  });
}

it.each([
  ['gemini', 'geminiStream', ' [\r\n' + json.gemini + '\n] '],
  ['gemini', 'countGemini', ' {"totalTokens": 3} '],
  ['messages', 'countMessages', ' {"input_tokens": 3} '],
  ['responses', 'compact', ' ' + json.responses + ' '],
] as const)('%s 的 %s 保留完整响应', async (format, name, body) => {
  const f = await fixture(format);
  respond = (res) => { writeHeaders(res, false); res.end(body); };
  const sample = clientRequest(name, model, f.key.key);
  // 去掉 SDK 的 SSE 选项，覆盖 REST 返回完整 JSON 数组的情况。
  const response = await fetch(harness.address + sample.path.split('?')[0], {
    method: sample.method, headers: sample.headers, body: JSON.stringify(sample.body),
  });
  const raw = await response.text();
  expect(hash(raw), raw).toBe(hash(body));
  expect(response.status).toBe(201);
  expect(response.headers.get('x-request-id')).toBe('fixture-ok');
  await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
});

for (const retry of [false, true]) {
  it.each(['chat', 'messages', 'responses'] as const)('%s 原样 JSON 以 200 返回失败时按尝试结算，换通道=' + retry, async (format) => {
    const count = retry ? 2 : 1;
    withConfig({ proxyMaxChannelAttempts: count });
    const f = await fixture(format, true, count);
    const { db, schema } = await import('../../db/index.js');
    respond = (res, attempt) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(attempt === 1 ? JSON.stringify({ status: 'failed', usage: JSON.parse(json[format]).usage }) : json[format]);
    };
    const response = await harness.send(format, model, f.key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(retry ? 200 : 502);
    if (retry) expect(raw).toBe(json[format]);
    expect(requests).toBe(count);
    const rows = await f.logs();
    expect(rows).toMatchObject(f.channelIds.map((channelId, index) => ({
      channelId, status: index === 0 ? 'failed' : 'success', estimatedCost: 0.000008, ...usage,
    })));
    for (const row of rows) {
      expect(parseStoredJson(row.billingDetails)).toMatchObject({ usage, breakdown: { totalCost: 0.000008 } });
    }
    const channels = await db.select().from(schema.routeChannels).orderBy(schema.routeChannels.id).all();
    expect(channels[0]).toMatchObject({ failCount: 1, successCount: 0, totalCost: 0 });
    if (retry) expect(channels[1]).toMatchObject({ failCount: 0, successCount: 1, totalCost: 0.000008 });
    await vi.waitFor(async () => {
      const key = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, f.key.id)).get();
      expect(key).toMatchObject({ usedRequests: 1, usedCost: 0.000008 * count });
    });
  });
}

it.each([false, true])('Messages 兼容重发或换通道只使用最终响应，换通道=%s', async (changeChannel) => {
  withConfig({ disableCrossProtocolFallback: true });
  const f = await fixture('messages', true, changeChannel ? 2 : 1);
  respond = (res, attempt) => {
    if (attempt === 1) {
      res.writeHead(changeChannel ? 503 : 400, { 'x-request-id': 'failed', 'request-id': 'failed', 'content-type': 'application/json' });
      res.end('{"error":{"message":"messages is required"}}');
    } else {
      res.writeHead(201, { 'x-request-id': 'second', 'content-type': 'application/json' });
      res.end(json.messages);
    }
  };
  const response = await harness.send('messages', model, f.key.key, false, {
    body: { thinking: { type: 'enabled', budget_tokens: 1024, display: 'omitted' }, max_tokens: 4096 },
  });
  const raw = await response.text();
  expect(hash(raw), raw).toBe(hash(json.messages));
  expect(response.headers.get('content-type')).toBe('application/json');
  expect(response.headers.get('x-request-id')).toBe('second');
  expect(response.headers.has('request-id')).toBe(false);
  expect(requests).toBe(2);
  expect((await f.logs()).filter(row => row.totalTokens)).toMatchObject([{ ...usage, status: 'success' }]);
});

const messageCache = '"cache_read_input_tokens":5,"cache_creation_input_tokens":7,"cache_creation":{"ephemeral_1h_input_tokens":7}';

it.each([false, true])('Messages 日志输入包含独立上报的缓存，计价分项不重叠（原样转发 %s）', async preserve => {
  const f = await fixture('messages', preserve);
  const wire = streams.messages.replace('"input_tokens":3', '"input_tokens":3,' + messageCache);
  respond = res => res.writeHead(200, { 'content-type': 'text/event-stream' }).end(wire);
  const response = await harness.send('messages', model, f.key.key, true);
  const raw = await response.text();
  if (preserve) expect(raw).toBe(wire);
  await harness.expectBilledOnce(f, {
    channelId: f.channelIds[0], stream: true, cost: 0.000032,
    usage: { promptTokens: 15, completionTokens: 1, totalTokens: 16 },
  });
  expect(parseStoredJson((await f.logs())[0].billingDetails)).toMatchObject({
    usage: { billablePromptTokens: 3, cacheReadTokens: 5, cacheCreationTokens: 7, promptTokensIncludeCache: true },
    breakdown: { inputCost: 0.000006, cacheReadCost: 0.00001, cacheCreationCost: 0.000014, outputCost: 0.000002 },
  });
});

it.each(['chat', 'responses', 'gemini'] as const)('把 Messages 转成 %s 时输入包含缓存读写，明细只列实际读取量', async format => {
  const f = await fixture('messages');
  for (const stream of [true, false]) {
    const wire = (stream ? streams : json).messages.replace('"input_tokens":3', '"input_tokens":3,' + messageCache);
    respond = res => res.writeHead(200, { 'content-type': stream ? 'text/event-stream' : 'application/json' }).end(wire);
    const body = format === 'chat' && stream ? clientRequest('chatUsage', model).body : undefined;
    const response = await harness.send(format, model, f.key.key, stream, { body });
    const raw = await response.text();
    const events = stream ? sseData(raw) : [JSON.parse(raw)];
    const usage = events.map(event => event.usage ?? event.response?.usage ?? event.usageMetadata).filter(Boolean).at(-1);
    expect(usage).toMatchObject({
      chat: { prompt_tokens: 15, completion_tokens: 1, total_tokens: 16, prompt_tokens_details: { cached_tokens: 5 } },
      responses: { input_tokens: 15, output_tokens: 1, total_tokens: 16, input_tokens_details: { cached_tokens: 5 } },
      gemini: { promptTokenCount: 15, candidatesTokenCount: 1, totalTokenCount: 16, cachedContentTokenCount: 5 },
    }[format]);
  }
});

it('Messages 原文被拒后首次规范化重发成功，原样返回 SSE 且只结算一次', async () => {
  withConfig({ proxyFirstByteTimeoutSec: 1, disableCrossProtocolFallback: true });
  const f = await harness.fixture(platforms.messages, [{ url, sourceModel: 'up-model', preserveOriginalContent: true }], 'up-model');
  const thinking = { type: 'enabled', budget_tokens: 1024 };
  const body = JSON.stringify({
    model: f.model, stream: true, max_tokens: 4096, thinking: { ...thinking, display: 'omitted' },
    messages: [{ role: 'user', content: 'ping' }],
  }, null, 2);
  const sent: string[] = [];
  respond = (res, attempt, text) => {
    sent.push(text);
    if (attempt === 1) {
      res.writeHead(400, { 'content-type': 'application/json', 'x-request-id': 'failed' });
      return res.end('{"error":{"message":"messages is required"}}');
    }
    writeHeaders(res, true);
    res.end(prelude + streams.messages);
  };
  const response = await fetch(harness.address + '/v1/messages', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': f.key.key }, body,
  });
  expect(await response.text()).toBe(prelude + streams.messages);
  expect(response.status).toBe(201);
  expect(response.headers.get('x-request-id')).toBe('fixture-ok');
  expect(sent).toHaveLength(2);
  expect(sent[0]).toBe(body);
  expect(JSON.parse(sent[1]).thinking).toEqual(thinking);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: true });
  expect((await f.logs())[0].firstByteLatencyMs).toBeGreaterThanOrEqual(0);
});

const textDelta = {
  chat: (content: string) => ({ choices: [{ delta: { content } }] }),
  responses: (delta: string) => ({ type: 'response.output_text.delta', output_index: 0, delta }),
  messages: (text: string) => ({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text } }),
  gemini: (text: string) => ({ candidates: [{ content: { parts: [{ text }] } }] }),
};
function textFrames(format: DownstreamFormat, chunks: string[]) {
  return chunks.map(text => 'data: ' + JSON.stringify(textDelta[format](text)) + '\r\n\r\n').join('');
}

it.each(downstreamFormats)('%s 原样流保留独立和跨帧思考标签、重复字符，只记一次用量', async (format) => {
  withConfig({ proxyEmptyContentFailEnabled: true });
  const f = await fixture(format);
  const chunks = ['<think>', '想', '想</thi', 'nk>答', '答'];
  const frames = textFrames(format, chunks);
  const body = format === 'messages' ? streams.messages.replace(firstMessage, firstMessage + frames)
    : format === 'responses' ? frames + streams.responses.replace('"text":"雪"', '"text":"' + chunks.join('') + '"')
      : frames + streams[format];
  respond = (res) => { writeHeaders(res, true); res.end(body); };
  const response = await harness.send(format, model, f.key.key, true);
  expect(Buffer.from(await response.arrayBuffer())).toEqual(Buffer.from(body));
  expect(response.status).toBe(201);
  expect(requests).toBe(1);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], stream: true, usage });
});

for (const error of [false, true]) {
  it.each(downstreamFormats)('%s 已写出后遇到' + (error ? '错误事件' : '无终止事件就结束') + '只记失败，既不补帧也不重放', async (format) => {
    const f = await fixture(format, true, 2);
    const body = (format === 'messages' ? firstMessage : '') + textFrames(format, ['<think>', 'partial</thi'])
      + (error ? 'event: error\ndata: {"error":{"message":"interrupted"}}\n\n' : '');
    respond = (res) => { writeHeaders(res, true); res.end(body); };
    const response = await harness.send(format, model, f.key.key, true);
    expect(await response.text()).toBe(body);
    await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{
      status: 'failed', terminationReason: 'upstream_error',
      totalTokens: format === 'messages' ? 3 : null,
    }]));
    expect(requests).toBe(1);
  });
}

it.each([
  { rule: 'override', body: { n: 2 }, sent: 1, preserve: false },
  { rule: 'default', body: {}, sent: 2, preserve: false },
  { rule: 'override', body: { n: 2 }, sent: '2', preserve: false },
  { rule: 'override', body: { n: 2 }, sent: 0, preserve: false },
  { rule: 'default', body: {}, sent: 2, preserve: true },
  { rule: null, body: { n: 2 }, sent: 2, preserve: true },
])('Chat 流按实际派发的 n=$sent 核对候选数（规则 $rule，原样转发 $preserve）', async ({ rule, body, sent, preserve }) => {
  const { normalizePayloadRulesConfig } = await import('../../services/payloadRules.js');
  const { parseProxyLogMetadata } = await import('../../../shared/proxyLogMeta.js');
  const f = await harness.fixture(platforms.chat, [{ url, sourceModel: 'up-model', preserveOriginalContent: preserve }], 'up-model');
  if (rule) withConfig({ payloadRules: normalizePayloadRulesConfig({
    [rule]: [{ models: [{ name: 'up-model' }], params: { n: sent } }],
  }) });
  let dispatched = '';
  const upstream = rule ? streams.chat.replace('data: [DONE]', '') : streams.chat;
  respond = (res, _, requestBody) => {
    dispatched = requestBody;
    writeHeaders(res, true);
    res.end(upstream);
  };
  const response = await harness.send('chat', f.model, f.key.key, true, { body });
  const raw = await response.text();
  expect(JSON.parse(dispatched).n).toBe(sent);
  await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
  const [log] = await f.logs();
  expect(log).toMatchObject({ ...usage, status: sent === 2 ? 'failed' : 'success' });
  if (preserve) {
    expect(raw).toBe(upstream);
    expect(parseProxyLogMetadata(log.errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: rule ? 'policy' : 'original' }]);
  } else {
    expect(raw.includes('data: [DONE]')).toBe(sent !== 2);
  }
});

const twoChoices = 'data: ' + JSON.stringify({
  choices: [
    { index: 0, delta: { content: 'a' }, finish_reason: 'stop' },
    { index: 1, delta: { content: 'b' }, finish_reason: null },
  ],
  usage: JSON.parse(json.chat).usage,
}) + '\n\n';
it.each([
  ['chat', '一个候选未完成', twoChoices, false],
  ['chat', '未完成的候选后收到 [DONE]', twoChoices + 'data: [DONE]\n\n', false],
  ['chat', '所有候选均已完成', twoChoices + 'data: {"choices":[{"index":1,"finish_reason":"stop"}]}\n\n', true],
  ['responses', '完成事件中状态仍在进行', streams.responses.replace('"status":"completed"', '"status":"in_progress"') + '\r\n\r\n', false],
  ['messages', '结束帧尚未定界', streams.messages, false],
] as const)('%s 原样流在%s时重置连接，按已确认的终态结算和绑定', async (format, _, body, success) => {
  withConfig({ proxyStickySessionEnabled: true });
  const f = await fixture(format);
  const { db, schema } = await import('../../db/index.js');
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const sticky = proxyChannelCoordinator.buildStickySessionKey({
    clientKind: format === 'messages' ? 'claude_code' : 'codex', sessionId, requestedModel: model,
    downstreamPath: downstreamPath(format, model, true), downstreamApiKeyId: f.key.id,
  });
  let upstream!: ServerResponse;
  respond = (res) => { upstream = res; writeHeaders(res, true); res.write(body); };
  const response = await harness.send(format, model, f.key.key, true, format === 'messages'
    ? { body: sessionBody }
    : { headers: { session_id: sessionId }, body: format === 'chat' ? { n: 2 } : undefined });
  const reader = response.body!.getReader();
  expect(await readSsePrefix(reader, Buffer.byteLength(body))).toEqual(Buffer.from(body));
  upstream.destroy();
  expect((await reader.read().catch(() => null))?.value).toBeUndefined();
  reader.releaseLock();
  await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
  expect(await f.logs()).toMatchObject([{
    status: success ? 'success' : 'failed', terminationReason: success ? 'completed' : 'upstream_error',
    estimatedCost: 0.000008, ...usage,
  }]);
  expect(requests).toBe(1);
  await vi.waitFor(async () => {
    expect(proxyChannelCoordinator.getStickyChannelId(sticky)).toBe(success ? f.channelIds[0] : null);
    const key = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, f.key.id)).get();
    expect(key?.usedCost).toBe(0.000008);
  });
});

it.each(['client_abort', 'upstream_error', 'timeout'])('Messages 传输中断 %s，保留已收用量并释放站点和全局名额', async (cause) => {
  withConfig({ proxyGlobalConcurrencyLimit: 1, proxyRequestTimeoutSec: cause === 'timeout' ? 0.5 : 4 });
  const f = await fixture('messages');
  const { db, schema } = await import('../../db/index.js');
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  await db.update(schema.sites).set({ maxConcurrency: 1 }).run();
  const site = await getRequiredRow(db.select().from(schema.sites));
  const leases = () => proxyChannelCoordinator.getSiteLoadSnapshot({ siteId: site.id }).activeLeaseCount;
  let upstream!: ServerResponse;
  let closed = false;
  respond = (res) => {
    upstream = res;
    res.once('close', () => { closed = true; });
    writeHeaders(res, true);
    res.write(firstMessage);
  };
  const controller = new AbortController();
  const response = await harness.send('messages', model, f.key.key, true, { signal: controller.signal });
  const reader = response.body!.getReader();
  expect((await readSsePrefix(reader)).toString()).toBe(firstMessage);
  expect(leases()).toBe(1);
  if (cause === 'client_abort') controller.abort();
  if (cause === 'upstream_error') upstream.destroy();
  await expect(reader.read()).rejects.toThrow();
  reader.releaseLock();
  await vi.waitFor(async () => {
    expect(closed).toBe(true);
    expect(leases()).toBe(0);
    expect(await f.logs()).toMatchObject([{
      status: 'failed', terminationReason: cause, promptTokens: 3, totalTokens: 3, estimatedCost: 0.000006,
    }]);
  });
  expect(requests).toBe(1);
  respond = (res) => { writeHeaders(res, false); res.end(json.messages); };
  const next = await harness.send('messages', model, f.key.key);
  // 真实上游故障会让唯一通道进入冷却，仍应通过全局并发检查（429）。
  expect(next.status, await next.text()).toBe(cause === 'upstream_error' ? 503 : 201);
});

it('首字节超时仍返回普通错误，关闭上游且不透出成功头', async () => {
  withConfig({ proxyFirstByteTimeoutSec: 0.15, proxyMaxChannelAttempts: 1 });
  const f = await fixture('messages');
  let closed = false;
  respond = (res) => {
    res.once('close', () => { closed = true; });
    writeHeaders(res, true);
    res.flushHeaders();
  };
  const response = await harness.send('messages', model, f.key.key, true);
  expect(response.ok).toBe(false);
  expect(response.headers.has('x-request-id')).toBe(false);
  expect(await response.text()).not.toContain('message_stop');
  await vi.waitFor(async () => {
    expect(closed).toBe(true);
    expect(await f.logs()).toMatchObject([{ status: 'failed', terminationReason: 'timeout' }]);
  });
  expect(requests).toBe(1);
});

it('单帧超过提交前暂存上限后仍能继续观察并结算', async () => {
  const f = await fixture('messages');
  const body = 'data: ' + '雪'.repeat(100_000) + '\n\n' + streams.messages;
  respond = (res) => { writeHeaders(res, true); res.end(body); };
  const response = await harness.send('messages', model, f.key.key, true);
  expect(hash(await response.text())).toBe(hash(body));
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: true });
});

it('多个流分别计量，不共享未结束的残帧', async () => {
  const f = await fixture('messages');
  const pending: ServerResponse[] = [];
  respond = (res, n) => {
    writeHeaders(res, true);
    res.write(firstMessage.replace('"input_tokens":3', '"input_tokens":' + n));
    pending.push(res);
    if (pending.length === 3) {
      for (const item of pending.reverse()) item.end(streams.messages.slice(firstMessage.length));
    }
  };
  const replies = await Promise.all([1, 2, 3].map(async () => {
    const response = await harness.send('messages', model, f.key.key, true);
    return hash(await response.text());
  }));
  expect(replies.sort()).toEqual([1, 2, 3].map(n => hash(streams.messages.replace('"input_tokens":3', '"input_tokens":' + n))).sort());
  await vi.waitFor(async () => expect((await f.logs()).map(row => row.totalTokens).sort()).toEqual([2, 3, 4]));
});

it('Gemini 数组首项不等 EOF，嵌套对象和字符串中的分隔符不拆帧', async () => {
  const f = await fixture('gemini');
  const first = ' [ {"candidates":[{"content":{"parts":[{"text":"雪,]\\\"[{}"}]}}],"usageMetadata":{"promptTokenCount":1}},\r\n';
  const tail = json.gemini + ' ]\n';
  let upstream!: ServerResponse;
  respond = (res) => { upstream = res; writeHeaders(res, false); res.write(first); };
  const response = await fetch(harness.address + '/v1beta/models/fixture-model:streamGenerateContent', {
    method: 'POST', headers: { 'x-goog-api-key': f.key.key, 'content-type': 'application/json' },
    body: '{"contents":[{"parts":[{"text":"ping"}]}]}',
  });
  const reader = response.body!.getReader();
  const prefix = (await reader.read()).value!;
  upstream.end(tail);
  const chunks = [prefix];
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  reader.releaseLock();
  expect(hash(Buffer.concat(chunks))).toBe(hash(first + tail));
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: true });
});

it.each(['session', 'oauth', 'protocol', 'stream', 'aggregate', 'array', 'array-as-sse', 'sse-as-array'])('响应不适用时与关闭开关结果一致，原因 %s', async (reason) => {
  const { db, schema } = await import('../../db/index.js');
  const format = reason.includes('array') ? 'gemini' : reason === 'protocol' ? 'chat' : 'responses';
  const stream = reason === 'stream' || reason === 'sse-as-array';
  const upstreamStream = reason === 'aggregate' || reason === 'array-as-sse';
  const results = [];
  using clock = vi.spyOn(Date, 'now');
  clock.mockReturnValue(1_700_000_000_000);
  for (const enabled of [false, true]) {
    const f = await harness.fixture(format === 'gemini' ? 'gemini' : 'openai', [
      { url, sourceModel: 'up-model', preserveOriginalContent: enabled },
    ], model);
    if (reason === 'session') await db.update(schema.accounts).set({ extraConfig: '{"credentialMode":"session"}' }).run();
    if (reason === 'oauth') await db.update(schema.accounts).set({ oauthProvider: 'openai' }).run();
    respond = (res) => {
      writeHeaders(res, upstreamStream);
      if (reason === 'sse-as-array') res.end('[' + json.gemini + ']');
      else if (reason === 'array-as-sse') res.end(streams.gemini);
      else res.end(upstreamStream ? streams.responses : format === 'gemini' ? json.gemini : json.responses);
    };
    const response = format === 'gemini' && !stream ? await fetch(harness.address + '/v1beta/models/fixture-model:streamGenerateContent', {
      method: 'POST', headers: { 'x-goog-api-key': f.key.key, 'content-type': 'application/json' },
      body: '{"contents":[{"parts":[{"text":"ping"}]}]}',
    }) : await harness.send(format, model, f.key.key, stream);
    const raw = await response.text();
    expect(response.ok, raw).toBe(true);
    expect(response.headers.get('x-request-id')).toBeNull();
    const headers = Object.fromEntries([...response.headers].filter(([key]) => key !== 'date'));
    await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
    const [log] = await f.logs();
    const channel = await db.select().from(schema.routeChannels).get();
    results.push({
      status: response.status, headers, hash: hash(raw), outcome: log.status, end: log.terminationReason,
      success: channel?.successCount, failed: channel?.failCount,
    });
  }
  expect(results[1]).toEqual(results[0]);
});

it('联网搜索模拟仍合成 Responses 输出', async () => {
  const f = await harness.fixture('new-api', [{ url, sourceModel: '__search', preserveOriginalContent: true }], '__search');
  respond = (res) => { writeHeaders(res, false); res.end('{"data":[{"title":"match"}]}'); };
  const response = await harness.send('responses', '__search', f.key.key, false, { body: { tools: [{ type: 'web_search' }] } });
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(response.headers.has('x-request-id')).toBe(false);
  expect(JSON.parse(raw)).toMatchObject({ object: 'response', output: [expect.objectContaining({ type: 'web_search_call' }), expect.anything()] });
});

it.each(['invalid-json', 'invalid-utf8', 'error', 'keyword'])('非流式 2xx %s 在提交前换通道，不泄露首个响应', async (kind) => {
  withConfig({ disableCrossProtocolFallback: true, proxyErrorKeywords: ['fixture-failure'] });
  const f = await fixture('messages', true, 2);
  respond = (res, n) => {
    if (n === 1) {
      res.writeHead(200, { 'request-id': 'bad', 'content-type': 'application/json' });
      res.end(kind === 'invalid-json' ? '{'
        : kind === 'invalid-utf8' ? Buffer.concat([Buffer.from('{"content":"'), Buffer.of(255), Buffer.from('"}')])
          : kind === 'error' ? '{"error":{"message":"bad"}}' : '{"content":"fixture-failure"}');
      return;
    }
    writeHeaders(res, false);
    res.end(json.messages);
  };
  const response = await harness.send('messages', model, f.key.key);
  expect(await response.text()).toBe(json.messages);
  expect(response.headers.get('request-id')).toBe('msg-ok');
  expect(requests).toBe(2);
  expect(await f.logs()).toMatchObject([{ status: 'failed' }, { status: 'success', totalTokens: 4 }]);
});

it.each([
  ['messages', true],
  ['messages', false],
  ['chat', false],
  ['responses', false],
] as const)('%s 原样转发 %s：慢客户端触发背压时，等 drain 再读下一段', async (format, original) => {
  const f = await fixture(format, original);
  const runtime = await import('../executors/types.js');
  const writers = await import('../surfaces/surfaceStreamWriter.js');
  const getReader = runtime.getRuntimeResponseReader;
  const makeWriter = writers.createSurfaceStreamWriter;
  let reads = 0;
  const blocked = Promise.withResolvers<ServerResponse>();
  using readSpy = vi.spyOn(runtime, 'getRuntimeResponseReader');
  readSpy.mockImplementationOnce((response) => {
    const reader = getReader(response);
    assert.isDefined(reader);
    const read = reader.read.bind(reader);
    vi.spyOn(reader, 'read').mockImplementation(() => { reads++; return read(); });
    return reader;
  });
  using writerSpy = vi.spyOn(writers, 'createSurfaceStreamWriter');
  writerSpy.mockImplementationOnce((raw) => {
    const write = raw.write.bind(raw);
    vi.spyOn(raw, 'write').mockImplementationOnce((bytes: Uint8Array) => {
      write(bytes);
      blocked.resolve(raw);
      return false;
    });
    return makeWriter(raw);
  });
  let upstream!: ServerResponse;
  const prefix = format === 'messages' ? firstMessage : '';
  const first = prefix + (original ? '' : textFrames(format, [format === 'chat' ? '初' : '雪']));
  const rest = streams[format].slice(prefix.length);
  respond = (res) => { upstream = res; writeHeaders(res, true); res.write(first); };
  const response = await harness.send(format, model, f.key.key, true);
  await new Promise<void>((resolve) => upstream.end(rest, resolve));
  expect(reads).toBe(1);
  const socket = await blocked.promise;
  socket.emit('drain');
  const raw = await response.text();
  expect(reads).toBeGreaterThan(1);
  if (original) expect(raw).toBe(streams.messages);
  else if (format === 'chat') expect(raw).toMatch(/初.*雪.*\[DONE\]/s);
  else expect(raw).toMatch(format === 'messages' ? /雪.*message_stop/s : /雪.*response\.completed/s);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: true });
});

it('Chat 提交首个有效内容前中断仍能换通道，不把前一站的前缀发出去', async () => {
  const f = await fixture('chat', true, 2);
  const runtime = await import('../executors/types.js');
  const getReader = runtime.getRuntimeResponseReader;
  const first = Promise.withResolvers<void>();
  using readSpy = vi.spyOn(runtime, 'getRuntimeResponseReader');
  readSpy.mockImplementationOnce((response) => {
    const reader = getReader(response);
    assert.isDefined(reader);
    const read = reader.read.bind(reader);
    vi.spyOn(reader, 'read').mockImplementationOnce(async () => {
      const chunk = await read();
      first.resolve();
      return chunk;
    });
    return reader;
  });
  let firstUpstream!: ServerResponse;
  respond = (res, attempt) => {
    if (attempt === 1) {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'x-request-id': 'failed' });
      firstUpstream = res;
      res.write('data: {"choices":[{"delta":{"role":"assistant"}}],"usage":{"prompt_tokens":2}}\r\n\r\n');
    } else {
      writeHeaders(res, true);
      res.end(streams.chat);
    }
  };
  const pending = harness.send('chat', model, f.key.key, true);
  await first.promise;
  firstUpstream.destroy();
  const response = await pending;
  expect(await response.text()).toBe(streams.chat);
  expect(response.headers.get('x-request-id')).toBe('fixture-ok');
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([
    { status: 'failed', promptTokens: 2, totalTokens: 2 }, { status: 'success', totalTokens: 4 },
  ]));
  expect(requests).toBe(2);
});

it.each(['policy', 'files'])('请求经过 %s 处理时响应仍原样，调试只记录一次响应正文', async (kind) => {
  const { normalizePayloadRulesConfig } = await import('../../services/payloadRules.js');
  const { getProxyDebugTraceDetail, listProxyDebugTraces } = await import('../../services/proxyDebugTraceStore.js');
  const { parseProxyLogMetadata } = await import('../../../shared/proxyLogMeta.js');
  const f = await fixture('chat');
  withConfig({
    proxyDebugTraceEnabled: true, proxyDebugCaptureBodies: true, proxyDebugCaptureHeaders: true,
    ...(kind === 'policy' ? { payloadRules: normalizePayloadRulesConfig({
      override: [{ models: [{ name: 'up-model' }], params: { temperature: 0.5 } }],
    }) } : {}),
  });
  respond = (res) => { writeHeaders(res, false); res.end(json.chat); };
  const response = await harness.send('chat', model, f.key.key, false, {
    body: kind === 'files' ? { messages: [{ role: 'user', content: [
      { type: 'file', file: { filename: 'image.png', file_data: 'AA==', mime_type: 'image/png' } },
    ] }] } : {},
    headers: { cookie: 'private-cookie', 'x-metapi-private': 'private-value' },
  });
  expect(await response.text()).toBe(json.chat);
  const [log] = await f.logs();
  expect(parseProxyLogMetadata(log.errorMessage!).protocol?.dispatches).toMatchObject([{ requestBody: kind }]);
  const detail = await getProxyDebugTraceDetail((await listProxyDebugTraces({}))[0].id);
  assert.isNotNull(detail);
  expect(detail.attempts).toMatchObject([{ responseBodyJson: null }]);
  expect(parseStoredJson(detail.attempts[0].memoryWriteJson)).toMatchObject({ responseBodyMode: 'original' });
  expect(parseStoredJson(detail.trace.finalResponseBodyJson)).toMatchObject({ model: 'up-model' });
  expect(JSON.stringify(detail)).not.toMatch(/private-|set-cookie|fixture-matrix-/);
});

it.each([true, false])('观察异常后到达 EOF，保留原字节和原绑定，已有部分计量 %s', async (metered) => {
  const f = await fixture('messages');
  const { db, schema } = await import('../../db/index.js');
  const { proxyChannelCoordinator, sticky } = await stickySession(f);
  proxyChannelCoordinator.bindStickyChannel(sticky, f.channelIds[0]);
  const body = Buffer.concat([Buffer.from((metered ? firstMessage : '') + 'data: '), Buffer.of(255), Buffer.from('\r\n\r\n')]);
  respond = (res) => { writeHeaders(res, true); res.end(body); };
  const response = await harness.send('messages', model, f.key.key, true, { body: sessionBody });
  expect(hash(Buffer.from(await response.arrayBuffer()))).toBe(hash(body));
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{
    status: 'success', terminationReason: null, totalTokens: metered ? 3 : null, estimatedCost: metered ? 0.000006 : null,
    errorMessage: expect.stringContaining(metered ? '[usage:upstream]' : '[usage:unknown]'),
  }]));
  const { projectInsightLog } = await import('../../services/proxyLogQueryService.js');
  expect(projectInsightLog((await f.logs())[0], null)).toMatchObject({
    status: 'success', terminationReason: 'unknown', usageSource: metered ? 'upstream' : 'unknown',
    protocol: { streamEndReason: null }, errorMessage: expect.stringContaining(metered ? '仅结算已知用量' : '用量未知'),
  });
  await expectSticky(f);
  expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ failCount: 0, successCount: 0 });
});

it('Chat 仅有半截标签和 [DONE] 时，原样返回且不误判为空回复', async () => {
  withConfig({ proxyEmptyContentFailEnabled: true });
  const f = await fixture('chat');
  const body = textFrames('chat', ['<th']) + 'data: [DONE]\n\n';
  respond = (res) => { writeHeaders(res, true); res.end(body); };
  const response = await harness.send('chat', model, f.key.key, true);
  expect(await response.text()).toBe(body);
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{
    status: 'success', totalTokens: null, terminationReason: null, errorMessage: expect.stringContaining('finish_reason'),
  }]));
});

it.each(['', textFrames('chat', ['<thi', 'nk>', '</think>'])])('Chat 空内容判断先于原样提交，仍返回错误并保留上游用量 %#', async (prefix) => {
  withConfig({ proxyEmptyContentFailEnabled: true });
  const f = await fixture('chat');
  respond = (res) => {
    writeHeaders(res, true);
    res.end(prefix + 'data: {"choices":[],"usage":{"prompt_tokens":3}}\n\ndata: [DONE]\n\n');
  };
  const response = await harness.send('chat', model, f.key.key, true);
  expect(response.status).toBe(502);
  expect(response.headers.has('x-request-id')).toBe(false);
  expect(await response.text()).toContain('empty content');
  expect(await f.logs()).toMatchObject([{ status: 'failed', totalTokens: 3 }]);
});

it('原样 Messages 保留 SSE 媒体类型大小写，记录流传输、首字节时间并绑定会话', async () => {
  const { parseProxyLogMetadata } = await import('../../../shared/proxyLogMeta.js');
  const f = await fixture('messages');
  respond = (res) => {
    res.writeHead(201, { 'content-type': 'Text/Event-Stream', 'content-encoding': 'gzip' });
    res.end(gzipSync(streams.messages));
  };
  const response = await harness.send('messages', model, f.key.key, true, {
    body: sessionBody,
  });
  expect(hash(await response.text())).toBe(hash(streams.messages));
  expect(response.headers.get('content-type')).toBe('Text/Event-Stream');
  expect(response.headers.has('content-encoding')).toBe(false);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], stream: true, usage });
  await expectSticky(f);
  const [log] = await f.logs();
  expect(log.httpStatus).toBe(201);
  expect(log.firstByteLatencyMs).toBeGreaterThanOrEqual(0);
  expect(parseProxyLogMetadata(log.errorMessage!).protocol).toMatchObject({ downstreamTransport: 'sse', streamEndReason: 'completed' });
});

it.each([['sub2api', true], ['codex', false]] as const)('%s 按上游协议处理 store 后仍原样返回 SSE', async (platform, store) => {
  const f = await harness.fixture(platform, [{ url, sourceModel: 'up-model', preserveOriginalContent: true }], 'up-model');
  let sent = '';
  respond = (res, _, body) => {
    sent = body;
    writeHeaders(res, true);
    res.end(prelude + streams.responses);
  };
  const response = await harness.send('responses', f.model, f.key.key, true, { body: { store: true } });
  expect(await response.text()).toBe(prelude + streams.responses);
  expect(response.status).toBe(201);
  expect(requests).toBe(1);
  expect(JSON.parse(sent)).toMatchObject({ stream: true, store });
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], stream: true, usage });
});

it.each([true, false])('仅有 SSE 事件名的失败终帧不更新续接 ID，原样转发 %s', async (preserveOriginalContent) => {
  const { buildCodexSessionResponseStoreKey, getCodexSessionResponseId, setCodexSessionResponseId } =
    await import('../runtime/codexSessionResponseStore.js');
  const f = await harness.fixture('codex', [{ url, sourceModel: 'up-model', preserveOriginalContent }], model);
  const sessionId = 'failed-terminal-' + preserveOriginalContent;
  const key = buildCodexSessionResponseStoreKey({ sessionId, downstreamKeyId: f.key.id });
  setCodexSessionResponseId(key, 'resp_good');
  const body = 'event: response.failed\ndata: {"response":{"id":"resp_bad","status":"completed","usage":{"output_tokens":1}}}\n\n';
  respond = (res) => { writeHeaders(res, true); res.end(body); };
  const response = await harness.send('responses', model, f.key.key, true, { headers: { session_id: sessionId } });
  const raw = await response.text();
  if (preserveOriginalContent) expect(raw).toBe(body);
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{ status: 'failed', completionTokens: 1 }]));
  expect(getCodexSessionResponseId(key)).toBe('resp_good');
});

it('原样 Responses 的终止 ID 用于下轮工具结果，切到仅同协议后重新校验粘性通道', async () => {
  withConfig({ proxyStickySessionEnabled: true, protocolRoutingMode: 'prefer' });
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const { recordUpstreamEndpointFailure } = await import('../../services/upstreamEndpointRuntimeMemory.js');
  const { db, schema } = await import('../../db/index.js');
  const f = await harness.fixture('codex', [{ url, sourceModel: 'up-model', preserveOriginalContent: true }], model);
  const headers = { session_id: 'original-response-fixture' };
  const sticky = proxyChannelCoordinator.buildStickySessionKey({
    clientKind: 'codex', sessionId: headers.session_id, requestedModel: model,
    downstreamPath: '/v1/responses', downstreamApiKeyId: f.key.id,
  });
  const bodies: Array<Record<string, unknown>> = [];
  respond = (res, _, body) => {
    bodies.push(JSON.parse(body));
    writeHeaders(res, true);
    res.end(streams.responses);
  };
  const tools = [{ type: 'function_call_output', call_id: 'call_1', output: 'ok' }];
  for (const input of ['ping', tools]) {
    const response = await harness.send('responses', model, f.key.key, true, { headers, body: { input } });
    expect(await response.text()).toBe(streams.responses);
    await vi.waitFor(() => expect(proxyChannelCoordinator.getStickyChannelId(sticky)).toBe(f.channelIds[0]));
  }
  expect(bodies.map(body => body.previous_response_id)).toEqual([undefined, 'resp_fixture']);
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{ ...usage }, { ...usage }]));

  // 另一请求已确认该账号的 Responses 端点不可用，粘性绑定和已有 ID 不能绕过新策略。
  const [account] = await db.select().from(schema.accounts).all();
  recordUpstreamEndpointFailure({
    siteId: account.siteId, accountId: account.id, identityRevision: account.identityRevision,
    modelName: 'up-model', downstreamFormat: 'responses', endpoint: 'responses', status: 404, errorText: '404 page not found',
  });
  withConfig({ protocolRoutingMode: 'strict' });
  const blocked = await harness.send('responses', model, f.key.key, true, { headers, body: { input: tools } });
  expect(blocked.status).toBe(503);
  expect((await blocked.json()).error.message).toContain('responses');
  expect(requests).toBe(2);
  expect(proxyChannelCoordinator.getStickyChannelId(sticky)).toBe(f.channelIds[0]);
});

it('Gemini 整包收到 JSON 基本值时按无效响应处理', async () => {
  const f = await fixture('gemini');
  respond = (res) => { writeHeaders(res, false); res.end('"invalid"'); };
  const response = await harness.send('gemini', model, f.key.key);
  expect(response.status, await response.text()).toBe(502);
  expect(response.headers.has('x-request-id')).toBe(false);
  expect(await f.logs()).toMatchObject([{ status: 'failed' }]);
});

it('客户端暂停消费时实测 HTTP 背压，恢复后校验整个长流', async () => {
  const f = await fixture('messages');
  const writers = await import('../surfaces/surfaceStreamWriter.js');
  const makeWriter = writers.createSurfaceStreamWriter;
  let downstream!: ServerResponse;
  using writerSpy = vi.spyOn(writers, 'createSurfaceStreamWriter');
  writerSpy.mockImplementationOnce((raw) => {
    downstream = raw;
    return makeWriter(raw);
  });
  const frame = Buffer.from(': ' + 'a'.repeat(32 * 1024) + '\r\n\r\n');
  const tail = streams.messages.slice(firstMessage.length);
  const expected = createHash('sha256').update(firstMessage);
  let remaining = 512;
  respond = (res) => {
    writeHeaders(res, true);
    res.write(firstMessage);
    const pump = () => {
      while (remaining && !res.destroyed) {
        remaining--;
        expected.update(frame);
        if (!res.write(frame)) {
          res.once('drain', pump);
          return;
        }
      }
      res.end(tail);
    };
    pump();
  };
  const response = await harness.send('messages', model, f.key.key, true);
  await vi.waitFor(() => {
    expect(downstream.writableNeedDrain).toBe(true);
    expect(remaining).toBeGreaterThan(0);
  });
  const received = createHash('sha256');
  for await (const chunk of response.body!) received.update(chunk);
  expect(received.digest('hex')).toBe(expected.update(tail).digest('hex'));
  expect(remaining).toBe(0);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], stream: true, usage });
});

it('保留整包 JSON 开头的 UTF-8 BOM，解析和计量时跳过它', async () => {
  const f = await fixture('messages');
  const body = Buffer.from('\uFEFF' + json.messages);
  respond = (res) => { writeHeaders(res, false); res.end(body); };
  const response = await harness.send('messages', model, f.key.key);
  expect(hash(Buffer.from(await response.arrayBuffer()))).toBe(hash(body));
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: false });
});

it('Gemini 已送达 finishReason 后继续接收独立的用量帧', async () => {
  const f = await fixture('gemini');
  const head = 'data: {"candidates":[{"finishReason":"STOP"}]}\n\n';
  const tail = 'data: {"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":1,"totalTokenCount":4}}\n\n';
  let upstream!: ServerResponse;
  respond = (res) => { upstream = res; writeHeaders(res, true); res.write(head); };
  const response = await harness.send('gemini', model, f.key.key, true);
  const reader = response.body!.getReader();
  expect((await readSsePrefix(reader)).toString()).toBe(head);
  upstream.end(tail);
  const received = [];
  for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) received.push(chunk.value);
  expect(Buffer.concat(received).toString()).toBe(tail);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], stream: true, usage });
});

for (const cause of ['client_abort', 'upstream_reset', 'timeout']) {
  it.each(downstreamFormats)('%s 正常终止事件后 ' + cause + ' 不撤销成功和计量', async (format) => {
    if (cause === 'timeout') withConfig({ proxyRequestTimeoutSec: 0.5 });
    const { db, schema } = await import('../../db/index.js');
    const f = format === 'responses'
      ? await harness.fixture('codex', [{ url, sourceModel: 'up-model', preserveOriginalContent: true }], model)
      : await fixture(format);
    const body = streams[format] + '\r\n\r\n';
    let upstream!: ServerResponse;
    let closed = false;
    respond = (res) => {
      upstream = res;
      res.once('close', () => { closed = true; });
      writeHeaders(res, true);
      res.write(body);
    };
    const controller = new AbortController();
    const session = 'original-' + cause;
    const response = await harness.send(format, model, f.key.key, true, {
      signal: controller.signal, body: format === 'messages' ? sessionBody : undefined,
      headers: format === 'responses' ? { session_id: session } : undefined,
    });
    const reader = response.body!.getReader();
    const received = await readSsePrefix(reader, Buffer.byteLength(body));
    expect(hash(received)).toBe(hash(body));
    if (cause === 'client_abort') controller.abort();
    if (cause === 'upstream_reset') upstream.destroy();
    // 对端主动重置时允许传输报错，但不能追加错误或成功事件。
    const tail = await reader.read().catch(() => null);
    expect(tail?.value).toBeUndefined();
    reader.releaseLock();
    await vi.waitFor(async () => {
      expect(closed).toBe(true);
      expect(await f.logs()).toHaveLength(1);
    });
    expect(await f.logs()).toMatchObject([{
      status: 'success', terminationReason: 'completed', httpStatus: 201, ...usage, estimatedCost: 0.000008,
    }]);
    await harness.expectBilledOnce(f, { channelId: f.channelIds[0], stream: true, usage });
    expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ successCount: 1, failCount: 0 });
    expect(requests).toBe(1);
    if (format === 'messages') await expectSticky(f);
    if (format === 'responses') {
      const { getCodexSessionResponseId, buildCodexSessionResponseStoreKey } = await import('../runtime/codexSessionResponseStore.js');
      expect(getCodexSessionResponseId(buildCodexSessionResponseStoreKey({ sessionId: session, downstreamKeyId: f.key.id }))).toBe('resp_fixture');
    }
  });
}

function largeStream(format: Exclude<DownstreamFormat, 'chat'>) {
  if (format === 'responses') {
    const echoed = {
      ...JSON.parse(json.responses), instructions: 'i'.repeat(200 * 1024),
      tools: [{ type: 'function', name: 'inspect', description: 't'.repeat(100 * 1024) }],
    };
    const created = { ...echoed, status: 'in_progress', output: [], usage: null };
    return 'event: response.created\ndata: ' + JSON.stringify({ type: 'response.created', response: created }) + '\n\n'
      + 'event: response.completed\ndata: ' + JSON.stringify({ type: 'response.completed', response: echoed }) + '\n\n';
  }
  if (format === 'gemini') {
    const inlineData = { mimeType: 'image/png', data: 'YQAA'.repeat(256 * 1024) };
    return 'data: ' + JSON.stringify({ candidates: [{ content: { parts: [{ inlineData }] } }] }) + '\n\n'
      + 'data: {"candidates":[{"finishReason":"STOP"}]}\n\n'
      + 'data: {"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":1,"totalTokenCount":4}}\n\n';
  }
  const args = JSON.stringify({ content: 'a'.repeat(40 * 1024) });
  const deltas = [];
  for (let i = 0; i < args.length; i += 16) {
    const delta = { type: 'input_json_delta', partial_json: args.slice(i, i + 16) };
    deltas.push('event: content_block_delta\ndata: ' + JSON.stringify({ type: 'content_block_delta', index: 0, delta }) + '\n\n');
  }
  return firstMessage.replace('"output_tokens":0', '"output_tokens":1')
    + 'data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_1","name":"write","input":{}}}\n\n'
    + deltas.join('') + 'data: {"type":"content_block_stop","index":0}\n\n'
    + streams.messages.slice(firstMessage.length).replace('"output_tokens":1', '"output_tokens":9999') + '\n\n';
}

it.each(['messages', 'responses', 'gemini'] as const)('%s 正常大响应的状态、用量和费用与关闭开关时一致', async (format) => {
  const body = largeStream(format);
  const results = [];
  for (const enabled of [false, true]) {
    const f = await fixture(format, enabled);
    respond = (res) => { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.end(body); };
    const response = await harness.send(format, model, f.key.key, true);
    const bytes = Buffer.from(await response.arrayBuffer());
    if (enabled) expect(hash(bytes)).toBe(hash(body));
    await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
    const [log] = await f.logs();
    const { status, terminationReason, promptTokens, completionTokens, totalTokens, estimatedCost } = log;
    results.push({ http: response.status, status, terminationReason, promptTokens, completionTokens, totalTokens, estimatedCost });
  }
  expect(results[0]).toMatchObject({
    http: 200, status: 'success', terminationReason: 'completed',
    promptTokens: 3, completionTokens: format === 'messages' ? 9999 : 1,
  });
  expect(results[0].estimatedCost).toBeGreaterThan(0);
  expect(results[1]).toEqual(results[0]);
});

it.each(['messages', 'gemini', 'responses'] as const)('%s 只跳过横跨多个块的超大帧或数组元素，保留前后计量', async (format) => {
  const f = format === 'responses'
    ? await harness.fixture('codex', [{ url, sourceModel: 'up-model', preserveOriginalContent: true }], model)
    : await fixture(format);
  const { db, schema } = await import('../../db/index.js');
  const { buildCodexSessionResponseStoreKey, setCodexSessionResponseId, getCodexSessionResponseId } =
    await import('../runtime/codexSessionResponseStore.js');
  const session = 'oversized-terminal';
  const storeKey = buildCodexSessionResponseStoreKey({ sessionId: session, downstreamKeyId: f.key.id });
  if (format === 'responses') setCodexSessionResponseId(storeKey, 'resp_old');
  const array = format === 'gemini';
  const head = array ? '[{"usageMetadata":{"promptTokenCount":3}},{"inlineData":{"data":"'
    : format === 'messages' ? firstMessage + 'data: {"type":"future","payload":"'
      : textFrames('responses', ['partial']) + 'event: response.completed\r\ndata: {"type":"response.completed","response":{"instructions":"';
  const tail = array ? ',\\"[]{}"}},{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"candidatesTokenCount":1,"totalTokenCount":4}}]'
    : format === 'messages' ? '"}\r\n\r\n' + streams.messages.slice(firstMessage.length)
      : '","usage":{"input_tokens":3,"output_tokens":1}}}\r\n\r\n';
  const expected = createHash('sha256');
  function* chunks() {
    expected.update(head);
    yield head;
    const part = Buffer.alloc(64 * 1024, 97);
    for (let i = 0; i < 512; i++) {
      expected.update(part);
      yield part;
    }
    expected.update(tail);
    yield tail;
  }
  respond = (res) => {
    writeHeaders(res, !array);
    Readable.from(chunks()).pipe(res);
  };
  const response = array ? await fetch(harness.address + '/v1beta/models/fixture-model:streamGenerateContent', {
    method: 'POST', headers: { 'x-goog-api-key': f.key.key, 'content-type': 'application/json' },
    body: '{"contents":[{"parts":[{"text":"ping"}]}]}',
  }) : await harness.send(format, model, f.key.key, true, {
    headers: format === 'responses' ? { session_id: session } : undefined,
  });
  const received = createHash('sha256');
  for await (const chunk of response.body!) received.update(chunk);
  expect(received.digest('hex')).toBe(expected.digest('hex'));
  await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
  if (format === 'responses') {
    // 若最后一帧本身超限，正常 EOF 也不能凭空补用量或把问题归给通道。
    expect(await f.logs()).toMatchObject([{
      status: 'success', terminationReason: null, totalTokens: null, estimatedCost: null, errorMessage: expect.stringContaining('用量未知'),
    }]);
    expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ failCount: 0, successCount: 0 });
    expect(getCodexSessionResponseId(storeKey)).toBeNull();
    return;
  }
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: true });
  expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ failCount: 0, successCount: 1 });
});
