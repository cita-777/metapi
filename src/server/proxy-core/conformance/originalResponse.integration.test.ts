import { downstreamFormats, useProxyConformance, type DownstreamFormat } from '../../test-fixtures/proxyConformance.js';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type ServerResponse } from 'node:http';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, beforeEach, expect, it, vi } from 'vitest';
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

const contentType = (sse: boolean) => (sse ? 'text/event-stream' : 'application/json') + '; charset=UTF-8; v=1';
function writeHeaders(res: ServerResponse, sse: boolean) {
  res.writeHead(201, {
    'content-type': contentType(sse), 'x-request-id': 'fixture-ok', 'request-id': 'msg-ok',
    'x-ratelimit-remaining-requests': '13', 'anthropic-ratelimit-requests-remaining': '14',
    connection: 'keep-alive, OpenAI-Processing-Ms', 'openai-processing-ms': '9',
    'set-cookie': 'fixture', server: 'fixture', via: 'fixture', 'access-control-allow-origin': 'fixture', 'cf-ray': 'fixture',
  });
}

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
    using clock = vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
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
  ['gemini', '/v1beta/models/fixture-model:streamGenerateContent', ' [\r\n' + json.gemini + '\n] '],
  ['gemini', '/v1beta/models/fixture-model:countTokens', ' {"totalTokens": 3} '],
  ['messages', '/v1/messages/count_tokens', ' {"input_tokens": 3} '],
  ['responses', '/v1/responses/compact', ' ' + json.responses + ' '],
] as const)('%s 的 %s 保留完整响应', async (format, path, body) => {
  const f = await fixture(format);
  respond = (res) => { writeHeaders(res, false); res.end(body); };
  const response = await fetch(harness.address + path, {
    method: 'POST', headers: { authorization: 'Bearer ' + f.key.key, 'content-type': 'application/json' },
    body: JSON.stringify(format === 'gemini' ? { contents: [{ parts: [{ text: 'ping' }] }] }
      : format === 'responses' ? { model, input: 'ping' } : { model, messages: [{ role: 'user', content: 'ping' }] }),
  });
  const raw = await response.text();
  expect(hash(raw), raw).toBe(hash(body));
  expect(response.status).toBe(201);
  expect(response.headers.get('x-request-id')).toBe('fixture-ok');
  await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
});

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

const partial = {
  chat: 'data: {"choices":[{"delta":{"content":"partial"}}]}\n\n',
  responses: 'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"partial"}\n\n',
  messages: firstMessage,
  gemini: 'data: {"candidates":[{"content":{"parts":[{"text":"partial"}]}}]}\n\n',
};
for (const error of [false, true]) {
  it.each(downstreamFormats)('%s 已写出后遇到' + (error ? '错误事件' : '无终止事件就结束') + '只记失败，既不补帧也不重放', async (format) => {
    const f = await fixture(format, true, 2);
    const body = partial[format] + (error ? 'event: error\ndata: {"error":{"message":"interrupted"}}\n\n' : '');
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

it.each(['client_abort', 'upstream_error', 'timeout'])('Messages 传输中断 %s，保留已收用量并释放站点和全局名额', async (cause) => {
  withConfig({ proxyGlobalConcurrencyLimit: 1, proxyRequestTimeoutSec: cause === 'timeout' ? 0.5 : 4 });
  const f = await fixture('messages');
  const { db, schema } = await import('../../db/index.js');
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  await db.update(schema.sites).set({ maxConcurrency: 1 }).run();
  const site = (await db.select().from(schema.sites).get())!;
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
  expect(Buffer.from((await reader.read()).value!).toString()).toBe(firstMessage);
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

it('事件超限后继续原样转发，已经收到的用量仍只结算一次', async () => {
  const f = await fixture('messages');
  const body = firstMessage + 'data: ' + '雪'.repeat(100_000) + '\n\n' + streams.messages;
  respond = (res) => { writeHeaders(res, true); res.end(body); };
  const response = await harness.send('messages', model, f.key.key, true);
  expect(hash(await response.text())).toBe(hash(body));
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{
    status: 'failed', promptTokens: 3, totalTokens: 3, estimatedCost: 0.000006,
    errorMessage: expect.stringContaining('exceeded limit'),
  }]));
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
  using clock = vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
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
    results.push([response.status, headers, hash(raw)]);
    await vi.waitFor(async () => expect(await f.logs()).toHaveLength(1));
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

it('慢客户端触发背压时，等 drain 再读下一段，已缓冲的字节顺序不变', async () => {
  const f = await fixture('messages');
  const runtime = await import('../executors/types.js');
  const writers = await import('../surfaces/surfaceStreamWriter.js');
  const getReader = runtime.getRuntimeResponseReader;
  const makeWriter = writers.createSurfaceStreamWriter;
  let reads = 0;
  const blocked = Promise.withResolvers<ServerResponse>();
  using readSpy = vi.spyOn(runtime, 'getRuntimeResponseReader').mockImplementationOnce((response) => {
    const reader = getReader(response)!;
    const read = reader.read.bind(reader);
    vi.spyOn(reader, 'read').mockImplementation(() => { reads++; return read(); });
    return reader;
  });
  using writerSpy = vi.spyOn(writers, 'createSurfaceStreamWriter').mockImplementationOnce((raw) => {
    const write = raw.write.bind(raw);
    vi.spyOn(raw, 'write').mockImplementationOnce((bytes: Uint8Array) => {
      write(bytes);
      blocked.resolve(raw);
      return false;
    });
    return makeWriter(raw);
  });
  let upstream!: ServerResponse;
  respond = (res) => { upstream = res; writeHeaders(res, true); res.write(firstMessage); };
  const response = await harness.send('messages', model, f.key.key, true);
  const socket = await blocked.promise;
  await new Promise<void>((resolve) => upstream.end(streams.messages.slice(firstMessage.length), resolve));
  expect(reads).toBe(1);
  socket.emit('drain');
  expect(await response.text()).toBe(streams.messages);
  expect(reads).toBeGreaterThan(1);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], usage, stream: true });
});

it('Chat 提交首个有效内容前中断仍能换通道，不把前一站的前缀发出去', async () => {
  const f = await fixture('chat', true, 2);
  const runtime = await import('../executors/types.js');
  const getReader = runtime.getRuntimeResponseReader;
  const first = Promise.withResolvers<void>();
  using readSpy = vi.spyOn(runtime, 'getRuntimeResponseReader').mockImplementationOnce((response) => {
    const reader = getReader(response)!;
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
  const detail = (await getProxyDebugTraceDetail((await listProxyDebugTraces({}))[0].id))!;
  expect(detail.attempts).toMatchObject([{ responseBodyJson: null }]);
  expect(JSON.parse(detail.attempts[0].memoryWriteJson!)).toMatchObject({ responseBodyMode: 'original' });
  expect(JSON.parse(detail.trace.finalResponseBodyJson!)).toMatchObject({ model: 'up-model' });
  expect(JSON.stringify(detail)).not.toMatch(/private-|set-cookie|fixture-matrix-/);
});

it('只有原样流超限且无先前计量时，用量和费用保持未知，不降低通道健康度', async () => {
  const f = await fixture('messages');
  const { db, schema } = await import('../../db/index.js');
  const body = 'data: ' + 'a'.repeat(262_144) + '\r\n\r\n' + streams.messages;
  respond = (res) => { writeHeaders(res, true); res.end(body); };
  const response = await harness.send('messages', model, f.key.key, true);
  expect(hash(await response.text())).toBe(hash(body));
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{
    totalTokens: null, estimatedCost: null, errorMessage: expect.stringContaining('exceeded limit'),
  }]));
  expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ failCount: 0 });
});

it('Chat 空内容判断先于原样提交，仍返回错误并保留上游用量', async () => {
  withConfig({ proxyEmptyContentFailEnabled: true });
  const f = await fixture('chat');
  respond = (res) => {
    writeHeaders(res, true);
    res.end('data: {"choices":[],"usage":{"prompt_tokens":3}}\n\ndata: [DONE]\n\n');
  };
  const response = await harness.send('chat', model, f.key.key, true);
  expect(response.status).toBe(502);
  expect(response.headers.has('x-request-id')).toBe(false);
  expect(await response.text()).toContain('empty content');
  expect(await f.logs()).toMatchObject([{ status: 'failed', totalTokens: 3 }]);
});

it('原样 Messages 保留 SSE 媒体类型大小写，记录流传输、首字节时间并绑定会话', async () => {
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const { parseProxyLogMetadata } = await import('../../../shared/proxyLogMeta.js');
  const f = await fixture('messages');
  const sessionId = '00000000-0000-4000-8000-000000000001';
  const sticky = proxyChannelCoordinator.buildStickySessionKey({
    clientKind: 'claude_code', sessionId, requestedModel: model, downstreamPath: '/v1/messages', downstreamApiKeyId: f.key.id,
  });
  respond = (res) => {
    res.writeHead(201, { 'content-type': 'Text/Event-Stream', 'content-encoding': 'gzip' });
    res.end(gzipSync(streams.messages));
  };
  const response = await harness.send('messages', model, f.key.key, true, {
    body: { metadata: { user_id: 'user_' + 'a'.repeat(64) + '_account__session_' + sessionId } },
  });
  expect(hash(await response.text())).toBe(hash(streams.messages));
  expect(response.headers.get('content-type')).toBe('Text/Event-Stream');
  expect(response.headers.has('content-encoding')).toBe(false);
  await harness.expectBilledOnce(f, { channelId: f.channelIds[0], stream: true, usage });
  await vi.waitFor(() => expect(proxyChannelCoordinator.getStickyChannelId(sticky)).toBe(f.channelIds[0]));
  const [log] = await f.logs();
  expect(log.httpStatus).toBe(201);
  expect(log.firstByteLatencyMs).toBeGreaterThanOrEqual(0);
  expect(parseProxyLogMetadata(log.errorMessage!).protocol).toMatchObject({ downstreamTransport: 'sse', streamEndReason: 'completed' });
});

it('Responses 终止事件的 ID 用于同一会话下轮工具结果，原样响应不受请求改写影响', async () => {
  const f = await harness.fixture('codex', [{ url, sourceModel: 'up-model', preserveOriginalContent: true }], model);
  const bodies: Array<Record<string, unknown>> = [];
  respond = (res, _, body) => {
    bodies.push(JSON.parse(body));
    writeHeaders(res, true);
    res.end(streams.responses);
  };
  for (const input of ['ping', [{ type: 'function_call_output', call_id: 'call_1', output: 'ok' }]]) {
    const response = await harness.send('responses', model, f.key.key, true, {
      headers: { session_id: 'original-response-fixture' }, body: { input },
    });
    expect(await response.text()).toBe(streams.responses);
  }
  expect(bodies.map(body => body.previous_response_id)).toEqual([undefined, 'resp_fixture']);
  await vi.waitFor(async () => expect(await f.logs()).toMatchObject([{ ...usage }, { ...usage }]));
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
  using writerSpy = vi.spyOn(writers, 'createSurfaceStreamWriter').mockImplementationOnce((raw) => {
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
