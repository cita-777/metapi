import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { EventEmitter, once } from 'node:events';
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { Readable } from 'node:stream';
import { text as readText } from 'node:stream/consumers';
import { brotliCompressSync, createGunzip, deflateSync, gzipSync, zstdCompressSync } from 'node:zlib';
import { eq } from 'drizzle-orm';
import Fastify, { type FastifyReply } from 'fastify';
import { afterAll, assert, beforeAll, describe, expect, it, vi } from 'vitest';
import { createLogicalRequestLifecycle, getCurrentRequestLifecycle, isManagedProxySurface, runWithLogicalRequest, type LogicalRequestLifecycle } from './logicalRequestLifecycle.js';

vi.mock('node:zlib', async (importOriginal) => {
  const zlib = await importOriginal<typeof import('node:zlib')>();
  return { ...zlib, createGunzip: vi.fn(zlib.createGunzip) };
});

const limit = 32 * 1024;
const app = Fastify({ bodyLimit: limit, forceCloseConnections: true });
const headers = { 'content-type': 'Application/JSON; charset=utf-8', authorization: 'Bearer synthetic-proxy' };
const json = Buffer.from(' { "input": "中文 🐦" }\n');
const codecs = [
  ['gzip', gzipSync], ['x-gzip', gzipSync], ['deflate', deflateSync],
  ['br', brotliCompressSync], ['zstd', zstdCompressSync],
] as const;
let address: string;
const onParsing = vi.fn<() => void>();
const onHandler = vi.fn<(lifecycle: LogicalRequestLifecycle | undefined, reply: FastifyReply) => void | Promise<void>>();
const unmanagedRoutes = new Set<string>();

beforeAll(async () => {
  await migrateTestDb();
  Object.assign((await import('../config.js')).config, {
    proxyToken: 'synthetic-proxy', proxyGlobalConcurrencyLimit: 1, proxyRequestTimeoutSec: 0,
  });
  app.addHook('preParsing', async () => { onParsing(); });
  // 只替换选路和转发，保留实际路由、鉴权、解析以及包裹处理器的逻辑请求生命周期。
  app.addHook('onRoute', (options) => {
    options.handler = async (request, reply) => {
      await onHandler(getCurrentRequestLifecycle(), reply);
      if (reply.sent) return;
      return {
        body: request.body, encoding: request.headers['content-encoding'],
        length: request.headers['content-length'], transfer: request.headers['transfer-encoding'],
      };
    };
  });
  app.post('/api/example', async () => ({}));
  app.addHook('onRoute', ({ method, url }) => {
    // Fastify 自动为 GET 注册 HEAD。
    for (const verb of [method].flat()) {
      if (verb !== 'HEAD' && !isManagedProxySurface(verb, url)) unmanagedRoutes.add(`${verb} ${url}`);
    }
  });
  await app.register((await import('../routes/proxy/router.js')).proxyRoutes);
  address = await app.listen({ host: '127.0.0.1', port: 0 });
});
afterAll(() => app.close());

function send(encoding: string, payload: Buffer | Readable, url = '/v1/responses') {
  return app.inject({ method: 'POST', url, headers: { ...headers, 'content-encoding': encoding }, payload });
}

async function expectNextRequest() {
  const response = await send('gzip', gzipSync(json));
  expect(response.statusCode, response.body).toBe(200);
}

async function uploadInParts(token: string, duringUpload: () => Promise<void>, compressed = true) {
  const body = compressed ? gzipSync(json) : json;
  const upload = httpRequest(address + '/v1/responses', {
    method: 'POST',
    headers: { ...headers, authorization: 'Bearer ' + token, ...(compressed ? { 'content-encoding': 'gzip' } : {}) },
  });
  upload.on('error', () => {});
  const started = compressed ? vi.mocked(createGunzip) : onParsing;
  started.mockClear();
  onHandler.mockClear();
  try {
    upload.write(body.subarray(0, 8));
    await vi.waitFor(() => expect(started).toHaveBeenCalledOnce());
    await duringUpload();
    const received = once(upload, 'response');
    upload.end(body.subarray(8));
    const [response] = await received;
    return { status: response.statusCode, body: JSON.parse(await readText(response)) };
  } finally {
    upload.destroy();
  }
}

describe('代理 JSON 请求体解压', () => {
  it('实际注册的代理路由只有本地资源、升级入口和预留接口不托管逻辑请求', () => {
    expect(unmanagedRoutes).toEqual(new Set([
      'GET /v1/models',
      'POST /v1/files', 'GET /v1/files', 'GET /v1/files/:fileId', 'GET /v1/files/:fileId/content', 'DELETE /v1/files/:fileId',
      'GET /v1/responses', 'GET /responses', 'GET /responses/*', 'POST /v1/images/variations',
    ]));
  });

  const conversations = [
    '/v1/responses', '/v1/responses/compact', '/responses', '/responses/compact',
    '/v1/chat/completions', '/chat/completions', '/v1/messages', '/v1/messages/count_tokens',
    '/v1beta/models/test:generateContent', '/gemini/v1/models/test:countTokens',
  ];
  it.each([
    ...conversations, '/v1/completions', '/v1/embeddings', '/v1/search', '/v1/rerank',
    '/v1/images/generations', '/v1/images/edits', '/v1/videos',
    '/v1internal:generateContent', '/v1internal:streamGenerateContent', '/v1internal:countTokens',
  ])('覆盖 %s', async (url) => {
    const { originalRequestText } = await import('./originalRequestCapture.js');
    using sites = vi.spyOn(await import('../services/originalContentSites.js'), 'mayHaveOriginalContentSite');
    sites.mockReturnValue(true);
    let original: string | undefined;
    onHandler.mockClear().mockImplementationOnce((_, reply) => { original = originalRequestText(reply.request); });
    const response = await send('gzip', gzipSync(json), url);
    expect(response.statusCode, response.body).toBe(200);
    expect(onHandler.mock.lastCall?.[0]).toBeDefined();
    expect(original).toBe(conversations.includes(url) ? json.toString() : undefined);
    expect(response.json()).toEqual({ body: JSON.parse(json.toString()), length: String(json.length) });
  });

  it.each(codecs)('接受 %s，同时拒绝损坏、截断和多余数据', async (encoding, encode) => {
    const compressed = encode(json);
    expect((await send(encoding, compressed)).json()).toEqual({ body: JSON.parse(json.toString()), length: String(json.length) });
    for (const data of [Buffer.alloc(0), Buffer.from('broken'), compressed.subarray(0, -1), Buffer.concat([compressed, Buffer.from('junk')])]) {
      const response = await send(encoding, data);
      expect(response.statusCode).toBe(400);
      expect(response.json()).toMatchObject({ error: { type: 'invalid_request_error' } });
    }
  });

  it('忽略大小写和空格，逆序解码，identity 不改变正文', async () => {
    const expected = { body: JSON.parse(json.toString()), length: String(json.length) };
    expect((await send('iDenTity', json)).json()).toEqual(expected);
    expect((await send(' GZip , identity, Br , ZSTD ', zstdCompressSync(brotliCompressSync(gzipSync(json))))).json()).toEqual(expected);
  });

  it('分块上传并在输出块边界拆开多字节字符，允许恰好等于上限', async () => {
    const text = 'a'.repeat(16381) + '中' + 'b'.repeat(limit - 16386);
    const compressed = gzipSync(JSON.stringify(text));
    const payload = Readable.from([...compressed].map((byte) => Buffer.of(byte)));
    const response = await send('gzip', payload);
    expect(response.json()).toEqual({ body: text, length: String(limit) });
  });

  it('保留 Fastify 对空正文、非 JSON、原型键和错误长度的处理', async () => {
    for (const text of ['', 'plain', '{"__proto__":{"test":true}}', '{"constructor":{"prototype":{"test":true}}}']) {
      expect((await send('gzip', gzipSync(text))).statusCode).toBe(400);
    }
    const response = await app.inject({
      method: 'POST', url: '/v1/responses',
      headers: { ...headers, 'content-encoding': 'gzip', 'content-length': '1' }, payload: gzipSync(json),
    });
    expect(response.statusCode).toBe(400);
  });

  it('拒绝超限的已知长度、分块输入、中间层与小输入解出的大正文', async () => {
    const large = gzipSync(JSON.stringify('x'.repeat(limit - 2)), { level: 0 });
    expect(large.length).toBeGreaterThan(limit);
    for (const payload of [large, Readable.from([large]), gzipSync('x'.repeat(limit + 1))]) {
      const response = await send('gzip', payload);
      expect(response.statusCode).toBe(413);
      expect(response.json()).toMatchObject({ error: { type: 'invalid_request_error' } });
    }
    expect((await send('gzip, br', brotliCompressSync(large))).statusCode).toBe(413);
    expect((await send('gzip, gzip, gzip, gzip, gzip', json)).statusCode).toBe(413);
  });

  it('按实际路由返回协议错误，未知编码不尝试部分解码', async () => {
    const openai = await send('unknown, gzip', json, '/v1/responses?hint=/messages');
    expect(openai.statusCode).toBe(415);
    expect(openai.json()).toMatchObject({ error: { type: 'invalid_request_error', message: expect.any(String) } });
    expect(openai.json()).not.toHaveProperty('type');
    const messages = await send('gzip', json, '/v1/messages/count_tokens');
    expect(messages.statusCode).toBe(400);
    expect(messages.json()).toMatchObject({ type: 'error', error: { type: 'invalid_request_error' } });
    const gemini = await send('other', json, '/v1internal:generateContent');
    expect(gemini.statusCode).toBe(415);
    expect(gemini.json()).toMatchObject({ error: { code: 415, status: 'INVALID_ARGUMENT' } });
  });

  it('未鉴权不创建解码器，也不提前报告编码错误', async () => {
    vi.mocked(createGunzip).mockClear();
    for (const encoding of ['gzip', 'unsupported']) {
      const response = await app.inject({
        method: 'POST', url: '/v1/responses', payload: json,
        headers: { 'content-type': 'application/json', 'content-encoding': encoding },
      });
      expect(response.statusCode).toBe(401);
    }
    expect(createGunzip).not.toHaveBeenCalled();
    await expectNextRequest();
  });

  it('并发已满时四种协议均在解码前返回与普通请求相同的 429', async () => {
    const occupied = createLogicalRequestLifecycle();
    vi.mocked(createGunzip).mockClear();
    try {
      expect(occupied.admitted).toBe(true);
      for (const url of ['/v1/responses', '/v1/messages', '/v1/chat/completions', '/v1beta/models/test:generateContent']) {
        const plain = await app.inject({ method: 'POST', url, headers, payload: json });
        const busy = await send('gzip', gzipSync(json), url);
        expect(busy.statusCode).toBe(429);
        expect(busy.json()).toEqual(plain.json());
      }
      expect(createGunzip).not.toHaveBeenCalled();
    } finally {
      occupied.release();
    }
    await expectNextRequest();
  });

  it('从解码到处理器只占一个名额，解析后沿用原截止时间', async () => {
    withConfig({ proxyRequestTimeoutSec: 60 });
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
    try {
      const result = await uploadInParts('synthetic-proxy', async () => {
        const busy = await app.inject({ method: 'POST', url: '/v1/responses', headers, payload: json });
        expect(busy.statusCode).toBe(429);
        await vi.advanceTimersByTimeAsync(20_000);
      });
      expect(result.status).toBe(200);
      const lifecycle = onHandler.mock.lastCall?.[0];
      expect(lifecycle?.deadlineAt).toBeLessThanOrEqual(Date.now() + 40_000);
      expect(lifecycle?.cause).toBe('completed');
    } finally {
      vi.useRealTimers();
    }
    await expectNextRequest();
  });

  it('无编码上传在解析前不占用名额，也不开始倒计时', async () => {
    withConfig({ proxyRequestTimeoutSec: 60 });
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
    try {
      const result = await uploadInParts('synthetic-proxy', async () => {
        await expectNextRequest();
        await vi.advanceTimersByTimeAsync(65_000);
      }, false);
      expect(result.status).toBe(200);
      expect(onHandler.mock.lastCall?.[0]?.deadlineAt).toBe(Date.now() + 60_000);
    } finally {
      vi.useRealTimers();
    }
  });

  it('上传停滞时总截止时间返回 504，销毁解码器并释放名额', async () => {
    withConfig({ proxyRequestTimeoutSec: 60 });
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
    const upload = httpRequest(address + '/v1/messages', {
      method: 'POST', headers: { ...headers, 'content-encoding': 'gzip' },
    });
    let response: IncomingMessage | undefined;
    upload.on('response', (received) => { response = received; });
    upload.on('error', () => {});
    vi.mocked(createGunzip).mockClear();
    onHandler.mockClear();
    try {
      upload.write(gzipSync(json).subarray(0, 8));
      await vi.waitFor(() => expect(createGunzip).toHaveBeenCalledOnce());
      const decoder = vi.mocked(createGunzip).mock.results[0].value;
      await vi.advanceTimersByTimeAsync(60_000);
      await vi.waitFor(() => expect(response?.statusCode).toBe(504));
      assert(response);
      expect(response.headers.connection).toBe('close');
      expect(JSON.parse(await readText(response))).toMatchObject({ type: 'error', error: { type: 'timeout_error' } });
      await vi.waitFor(() => expect(decoder.destroyed).toBe(true));
      expect(onHandler).not.toHaveBeenCalled();
      await expectNextRequest();
    } finally {
      vi.useRealTimers();
      upload.destroy();
    }
  });

  it('复用内部转发的生命周期，只有外层能释放名额', async () => {
    const outer = createLogicalRequestLifecycle();
    try {
      await runWithLogicalRequest(outer, expectNextRequest);
      expect(onHandler.mock.lastCall?.[0]).toBe(outer);
      expect(outer.active).toBe(true);
      expect((await send('gzip', gzipSync(json))).statusCode).toBe(429);
    } finally {
      outer.release();
    }
    await expectNextRequest();
  });

  it.each(['处理器', '响应'])('%s先结束时，另一个结束前仍保留名额', async (first) => {
    const gate = new EventEmitter();
    onHandler.mockClear().mockImplementationOnce(async (_lifecycle, reply) => {
      reply.hijack();
      if (first === '响应') {
        reply.raw.end();
        await once(gate, 'finish');
      } else {
        gate.once('finish', () => reply.raw.end());
      }
    });
    const pending = send('gzip', gzipSync(json)).then((response) => response.statusCode);
    try {
      await vi.waitFor(() => expect(onHandler).toHaveBeenCalledOnce());
      expect((await send('gzip', gzipSync(json))).statusCode).toBe(429);
    } finally {
      gate.emit('finish');
    }
    expect(await pending).toBe(200);
    await expectNextRequest();
  });

  it.each([
    ['gzip', 400, json], ['gzip', 400, gzipSync('not JSON')],
    ['gzip', 413, gzipSync('x'.repeat(limit + 1))], ['unknown', 415, json],
  ] as const)('编码 %s 解析失败返回 %i 后释放名额（%#）', async (encoding, status, body) => {
    expect((await send(encoding, body)).statusCode).toBe(status);
    await expectNextRequest();
  });

  it('管理路由、本地文件、预留接口、文本及 multipart 保持原样', async () => {
    for (const path of ['/api/example', '/v1/files', '/v1/images/variations']) {
      expect((await send('gzip', gzipSync(json), path)).json()).toMatchObject({ code: 'FST_ERR_CTP_INVALID_JSON_BODY' });
    }
    const text = await app.inject({
      method: 'POST', url: '/v1/responses', payload: 'plain',
      headers: { ...headers, 'content-type': 'text/plain', 'content-encoding': 'gzip' },
    });
    expect(text.json()).toMatchObject({ encoding: 'gzip', body: 'plain' });
    const multipart = await app.inject({
      method: 'POST', url: '/v1/images/edits', payload: json,
      headers: { ...headers, 'content-type': 'multipart/form-data; boundary=fixture', 'content-encoding': 'gzip' },
    });
    expect(multipart.json()).toMatchObject({ encoding: 'gzip', body: json.toJSON() });
  });

  it('上传中断时销毁解码器，无需等待请求体结束', async () => {
    vi.mocked(createGunzip).mockClear();
    const upload = httpRequest(address + '/v1/responses', {
      method: 'POST', headers: { ...headers, 'content-encoding': 'gzip' },
    });
    upload.on('error', () => {});
    try {
      upload.write(gzipSync(json).subarray(0, 8));
      await vi.waitFor(() => expect(createGunzip).toHaveBeenCalledOnce());
      const decoder = vi.mocked(createGunzip).mock.results[0].value;
      const closed = new Promise<void>((resolve) => decoder.once('close', resolve));
      upload.destroy();
      await closed;
      expect(decoder.destroyed).toBe(true);
      await expectNextRequest();
    } finally {
      upload.destroy();
    }
  });

  it.each([
    { change: '被停用', key: 'disabled-during-upload', error: 'API key is disabled', usedRequests: 0 },
    { change: '过期', key: 'expired-during-upload', error: 'API key is expired', usedRequests: 0 },
    { change: '用完最后一次额度', key: 'single-use-fixture', error: 'API key has exceeded max requests', usedRequests: 1 },
  ])('上传期间密钥$change，解析完成后拒绝当前请求且不计次', async ({ change, key, error, usedRequests }) => {
    const { db, schema } = await import('../db/index.js');
    await db.insert(schema.downstreamApiKeys).values({ key, name: change, maxRequests: 1 }).run();
    const matchKey = eq(schema.downstreamApiKeys.key, key);
    const result = await uploadInParts(key, async () => {
      if (change === '被停用') {
        await db.update(schema.downstreamApiKeys).set({ enabled: false }).where(matchKey).run();
      } else if (change === '过期') {
        await db.update(schema.downstreamApiKeys).set({ expiresAt: new Date(0).toISOString() }).where(matchKey).run();
      } else {
        // 本地模型列表也计请求次数，但不占用转发名额。
        const earlier = await app.inject({ method: 'GET', url: '/v1/models', headers: { authorization: 'Bearer ' + key } });
        expect(earlier.statusCode).toBe(200);
      }
    });
    expect(result).toEqual({ status: 403, body: { error } });
    expect(await db.select().from(schema.downstreamApiKeys).where(matchKey).get()).toMatchObject({ usedRequests, usedCost: 0 });
    await expectNextRequest();
  });

  it.each(['托管转托管', '托管转全局', '全局转托管'])('上传期间令牌归属变化（%s）时拒绝转发，两边都不计次', async (change) => {
    const { db, schema } = await import('../db/index.js');
    const keys = schema.downstreamApiKeys;
    const key = change === '托管转托管' ? 'managed-reassigned' : 'synthetic-proxy';
    if (change !== '全局转托管') await db.insert(keys).values({ key, name: change }).run();
    try {
      const result = await uploadInParts(key, async () => {
        await db.update(keys).set({ key: key + '-old' }).where(eq(keys.key, key)).run();
        if (change !== '托管转全局') await db.insert(keys).values({ key, name: change }).run();
      });
      expect(result).toEqual({ status: 401, body: { error: 'Invalid API key' } });
      expect(onHandler).not.toHaveBeenCalled();
      const rows = await db.select().from(keys).where(eq(keys.name, change)).all();
      expect(rows).toHaveLength(change === '托管转托管' ? 2 : 1);
      for (const row of rows) expect(row).toMatchObject({ usedRequests: 0, usedCost: 0 });
    } finally {
      await db.delete(keys).where(eq(keys.name, change)).run();
    }
    await expectNextRequest();
  });

  it('同一密钥上传期间策略更新，处理器使用最新策略并只计一次', async () => {
    const { db, schema } = await import('../db/index.js');
    const keys = schema.downstreamApiKeys;
    const key = 'updated-policy';
    await db.insert(keys).values({ key, name: key, supportedModels: '["old"]' }).run();
    const result = await uploadInParts(key, async () => {
      await db.update(keys).set({ supportedModels: '["new"]' }).where(eq(keys.key, key)).run();
    });
    expect(result.status).toBe(200);
    expect(onHandler.mock.lastCall?.[0]?.auth?.policy.supportedModels).toEqual(['new']);
    expect(await db.select().from(keys).where(eq(keys.key, key)).get()).toMatchObject({ usedRequests: 1 });
    await expectNextRequest();
  });

  it('分块上传在解压超限时立即返回 413，无需客户端结束上传', async () => {
    const upload = httpRequest(address + '/v1/messages', {
      method: 'POST', headers: { ...headers, 'content-encoding': 'gzip' },
    });
    try {
      const received = once(upload, 'response');
      upload.write(gzipSync('x'.repeat(limit * 2)));
      const [response] = await received;
      response.resume();
      expect(response.statusCode).toBe(413);
    } finally {
      upload.destroy();
    }
  });
});
