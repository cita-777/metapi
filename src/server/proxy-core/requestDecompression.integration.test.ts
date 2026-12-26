import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { once } from 'node:events';
import { request as httpRequest } from 'node:http';
import { Readable } from 'node:stream';
import { text as readText } from 'node:stream/consumers';
import { brotliCompressSync, createGunzip, deflateSync, gzipSync, zstdCompressSync } from 'node:zlib';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('node:zlib', async (importOriginal) => {
  const zlib = await importOriginal<typeof import('node:zlib')>();
  return { ...zlib, createGunzip: vi.fn(zlib.createGunzip) };
});

const limit = 32 * 1024;
const app = Fastify({ bodyLimit: limit, forceCloseConnections: true });
const headers = { 'content-type': 'Application/JSON; charset=utf-8', authorization: 'Bearer synthetic-proxy' };
const json = Buffer.from('{"input":"中文 🐦"}');
const codecs = [
  ['gzip', gzipSync], ['x-gzip', gzipSync], ['deflate', deflateSync],
  ['br', brotliCompressSync], ['zstd', zstdCompressSync],
] as const;
let address: string;

beforeAll(async () => {
  await migrateTestDb();
  (await import('../config.js')).config.proxyToken = 'synthetic-proxy';
  // 走真实注册、鉴权和正文解析，在进入选路前观察业务层收到的内容。
  app.addHook('preHandler', async (request, reply) => reply.send({
    body: request.body, encoding: request.headers['content-encoding'],
    length: request.headers['content-length'], transfer: request.headers['transfer-encoding'],
  }));
  app.post('/api/example', async () => ({}));
  await app.register((await import('../routes/proxy/router.js')).proxyRoutes);
  address = await app.listen({ host: '127.0.0.1', port: 0 });
});
afterAll(() => app.close());

function send(encoding: string, payload: Buffer | Readable, url = '/v1/responses') {
  return app.inject({ method: 'POST', url, headers: { ...headers, 'content-encoding': encoding }, payload });
}

describe('代理 JSON 请求体解压', () => {
  it.each([
    '/v1/responses', '/v1/responses/compact', '/responses', '/responses/compact',
    '/v1/chat/completions', '/chat/completions', '/v1/messages', '/v1/messages/count_tokens',
    '/v1/completions', '/v1/embeddings', '/v1/search', '/v1/rerank',
    '/v1/images/generations', '/v1/images/edits', '/v1/videos',
    '/v1beta/models/test:generateContent', '/gemini/v1/models/test:countTokens',
    '/v1internal:generateContent', '/v1internal:streamGenerateContent', '/v1internal:countTokens',
  ])('覆盖 %s', async (url) => {
    const response = await send('gzip', gzipSync(json), url);
    expect(response.statusCode, response.body).toBe(200);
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
    } finally {
      upload.destroy();
    }
  });

  it.each([
    { change: '被停用', key: 'disabled-during-upload', error: 'API key is disabled', usedRequests: 0 },
    { change: '用完最后一次额度', key: 'single-use-fixture', error: 'API key has exceeded max requests', usedRequests: 1 },
  ])('上传期间密钥$change，解析完成后拒绝当前请求且不计次', async ({ change, key, error, usedRequests }) => {
    const { db, schema } = await import('../db/index.js');
    await db.insert(schema.downstreamApiKeys).values({ key, name: change, maxRequests: 1 }).run();
    const matchKey = eq(schema.downstreamApiKeys.key, key);
    const auth = { ...headers, authorization: 'Bearer ' + key };
    const upload = httpRequest(address + '/v1/responses', {
      method: 'POST', headers: { ...auth, 'content-encoding': 'gzip' },
    });
    vi.mocked(createGunzip).mockClear();
    try {
      const compressed = gzipSync(json);
      const received = once(upload, 'response');
      upload.write(compressed.subarray(0, 8));
      await vi.waitFor(() => expect(createGunzip).toHaveBeenCalledOnce());
      if (change === '被停用') {
        await db.update(schema.downstreamApiKeys).set({ enabled: false }).where(matchKey).run();
      } else {
        const earlier = await app.inject({ method: 'POST', url: '/v1/responses', headers: auth, payload: json });
        expect(earlier.statusCode).toBe(200);
      }
      upload.end(compressed.subarray(8));
      const [response] = await received;
      expect(response.statusCode).toBe(403);
      expect(JSON.parse(await readText(response))).toEqual({ error });
      expect(await db.select().from(schema.downstreamApiKeys).where(matchKey).get()).toMatchObject({ usedRequests, usedCost: 0 });
    } finally {
      upload.destroy();
    }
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
