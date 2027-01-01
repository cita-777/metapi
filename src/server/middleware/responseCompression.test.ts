import Fastify, { type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import { createReadStream } from 'node:fs';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { promisify } from 'node:util';
import { brotliCompress, brotliDecompress, gunzip } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it, onTestFinished } from 'vitest';
import { isApiPath, isProxyApiPath, normalizeRequestPath } from './apiPath.js';
import { responseCompressionHook } from './responseCompression.js';

const jsonBody = { rows: Array.from({ length: 80 }, (_, id) => ({ id, name: '路由与模型 🚀', enabled: true })) };
const jsonBytes = Buffer.from(JSON.stringify(jsonBody));
const textBody = '测试文本与逐字节解码\n'.repeat(180);
const html = `<!doctype html><html><body>${textBody}</body></html>`;
const assets = {
  'app.js': 'export const label = "路由与模型";\n'.repeat(180),
  'app.css': '.route { color: #345; display: flex; }\n'.repeat(180),
  'icon.svg': `<svg xmlns="http://www.w3.org/2000/svg">${'<path d="M0 0L10 10"/>'.repeat(180)}</svg>`,
};
const acceptedHeaders = { 'accept-encoding': 'br, gzip' };

async function decode(payload: Buffer, encoding: unknown): Promise<Buffer> {
  if (encoding === 'br') return promisify(brotliDecompress)(payload);
  if (encoding === 'gzip') return promisify(gunzip)(payload);
  return payload;
}

function observeCompression(app: FastifyInstance) {
  let completion: { synchronous: boolean; body: unknown } | undefined;
  app.addHook('onSend', function (request, reply, payload, done) {
    let returned = false;
    responseCompressionHook.call(this, request, reply, payload, (error?: Error | null, result?: unknown) => {
      completion = { synchronous: !returned, body: result };
      if (error) done(error);
      else done(null, result);
    });
    returned = true;
  });
  return () => completion;
}

describe('root response compression', () => {
  let app: FastifyInstance;
  let root: string;
  let alreadyCompressed: Buffer;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'metapi-compression-test-'));
    await mkdir(join(root, 'assets'));
    await writeFile(join(root, 'index.html'), html);
    await writeFile(join(root, 'tiny.txt'), 'small');
    for (const [name, contents] of Object.entries(assets)) await writeFile(join(root, 'assets', name), contents);
    alreadyCompressed = await promisify(brotliCompress)(jsonBytes);

    app = Fastify();
    app.addHook('onSend', responseCompressionHook);
    await app.register(cors, { origin: true });
    await app.register(async (api) => {
      api.get('/api/json', async (_request, reply) => reply.header('content-length', jsonBytes.length).send(jsonBody));
      api.get('/api/buffer', async (_request, reply) => reply.type('application/json').send(jsonBytes));
      api.get('/api/small-json', async () => ({ ok: true }));
      api.get('/api/small-buffer', async (_request, reply) => reply.type('text/plain').send(Buffer.alloc(1023, 'x')));
      api.get('/api/multibyte', async (_request, reply) => reply.type('text/plain').send('路'.repeat(400)));
      api.get<{ Params: { length: string } }>('/api/text/:length', async (request, reply) => (
        reply.type('text/plain').send('x'.repeat(Number(request.params.length)))
      ));
      api.get<{ Querystring: { type: string } }>('/api/mime', async (request, reply) => reply.type(request.query.type).send(textBody));
      api.get<{ Querystring: { value: string } }>('/api/vary', async (request, reply) => (
        reply.header('vary', request.query.value.split('|')).type('text/plain').send(textBody)
      ));
      api.get<{ Params: { code: string } }>('/api/status/:code', async (request, reply) => (
        reply.code(Number(request.params.code)).type('text/plain').send(textBody)
      ));
      api.get('/api/no-transform', async (_request, reply) => (
        reply.header('cache-control', 'private, no-transform').type('text/plain').send(textBody)
      ));
      api.get('/api/encoded', async (_request, reply) => (
        reply.header('content-encoding', 'br').type('application/json').send(alreadyCompressed)
      ));
      api.get('/api/strong-etag', async (_request, reply) => (
        reply.header('etag', '"original"').type('text/plain').send(textBody)
      ));
      api.get('/api/sse', async (_request, reply) => reply.type('text/event-stream; charset=utf-8').send(textBody));
      api.get('/api/trpc/usage.export', async (_request, reply) => (
        reply.header('content-disposition', 'attachment; filename="logs.csv"').type('text/csv').send(Readable.from(textBody))
      ));
      api.get('/api/disk-download', async (_request, reply) => reply.type('text/html').send(createReadStream(join(root, 'index.html'))));
      await api.register(async (nested) => {
        nested.get('/api/nested/json', async () => jsonBody);
      });
    });
    for (const path of ['/monitor-proxy/ldoh', '/monitor-proxy-extra']) {
      app.get(path, async () => jsonBody);
    }
    app.get('/events', async (_request, reply) => reply.type('text/event-stream').send(Readable.from(textBody)));
    app.get('/unknown-stream', async (_request, reply) => reply.type('text/plain').send(Readable.from(textBody)));
    app.get('/web-stream', async (_request, reply) => reply.type('text/plain').send(Readable.toWeb(Readable.from(textBody))));
    await app.register(fastifyStatic, {
      root,
      prefix: '/',
      wildcard: false,
      setHeaders: (reply, path) => {
        if (path.includes(`${sep}assets${sep}`)) reply.header('cache-control', 'public, max-age=31536000, immutable');
        else if (path.endsWith(`${sep}index.html`)) reply.header('cache-control', 'no-cache');
      },
    });
    app.setNotFoundHandler(async (request, reply) => {
      const path = normalizeRequestPath(request.url);
      if (!isApiPath(path) && !isProxyApiPath(path)) return reply.sendFile('index.html');
      return reply.code(404).send({ error: 'Not found' });
    });
    await app.ready();
  });

  afterAll(async () => {
    await app?.close();
    if (root) await rm(root, { recursive: true, force: true });
  });

  it.each([
    ['br, gzip', 'br'], ['gzip', 'gzip'], ['identity', undefined], ['', undefined],
    ['gzip;q=1, br;q=0.5', 'gzip'], ['gzip;q=0.5, br;q=0.5', 'br'],
    ['br;q=0, gzip;q=1', 'gzip'], ['br;q=0, gzip;q=0', undefined],
    ['*', 'br'], ['br;q=0, *;q=0.5', 'gzip'], ['gzip;q=0, *;q=0.5', 'br'],
    ['br;q=0, gzip;q=0, *;q=1', undefined], ['*;q=0', undefined],
    ['gzip;q=0.8, br;q=0, *;q=0', 'gzip'],
    ['identity;q=1, br;q=0.5', undefined], ['identity;q=0, gzip;q=0.5', 'gzip'],
    [' BR ; q=0.500 , GZIP ; q=0.500 ', 'br'],
    ['br;q=invalid, gzip', 'gzip'], ['br;q=1.1, gzip;q=0.001', 'gzip'],
    ['br;q=0, br;q=1, gzip', 'gzip'], ['deflate', undefined],
  ])('negotiates %s as %s and preserves exact JSON bytes', async (accept, encoding) => {
    const response = await app.inject({ url: '/api/json', headers: { 'accept-encoding': accept } });
    expect(response.statusCode).toBe(200);
    expect(response.headers['content-encoding']).toBe(encoding);
    expect(await decode(response.rawPayload, encoding)).toEqual(jsonBytes);
    expect(Number(response.headers['content-length'])).toBe(response.rawPayload.length);
    expect(response.headers.vary).toBe('Origin, Accept-Encoding');
  });

  it('varies identity responses even when Accept-Encoding is absent', async () => {
    const response = await app.inject('/api/json');
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.headers.vary).toBe('Origin, Accept-Encoding');
    expect(response.rawPayload).toEqual(jsonBytes);
  });

  it.each(['/api/buffer', '/api/nested/json'])('compresses %s inherited from the root hook', async (url) => {
    const response = await app.inject({ url, headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBe('br');
    expect(await decode(response.rawPayload, 'br')).toEqual(jsonBytes);
  });

  it.each([0, 512, 1023, 1024])('applies the 1024-byte threshold to a %i-byte payload', async (length) => {
    const response = await app.inject({ url: `/api/text/${length}`, headers: acceptedHeaders });
    const encoding = length < 1024 ? undefined : 'br';
    expect(response.headers['content-encoding']).toBe(encoding);
    expect(await decode(response.rawPayload, encoding)).toEqual(Buffer.from('x'.repeat(length)));
  });

  it.each([
    ['/api/small-json', '{"ok":true}', undefined],
    ['/api/small-buffer', 'x'.repeat(1023), undefined],
    ['/api/multibyte', '路'.repeat(400), 'br'],
  ])('measures bytes rather than characters for %s', async (url, body, encoding) => {
    const response = await app.inject({ url: url!, headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBe(encoding);
    expect(await decode(response.rawPayload, encoding)).toEqual(Buffer.from(body!));
  });

  it.each(['application/json', 'application/problem+json', 'application/xml', 'text/html', 'text/css', 'text/javascript', 'application/javascript', 'image/svg+xml', 'text/plain'])('compresses %s', async (type) => {
    const response = await app.inject({ url: `/api/mime?type=${encodeURIComponent(type)}`, headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBe('br');
    expect(await decode(response.rawPayload, 'br')).toEqual(Buffer.from(textBody));
  });

  it.each(['image/png', 'application/octet-stream', 'application/zip', 'text/event-stream'])('leaves %s untouched', async (type) => {
    const response = await app.inject({ url: `/api/mime?type=${encodeURIComponent(type)}`, headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.rawPayload).toEqual(Buffer.from(textBody));
  });

  it.each(['Origin|Accept-Language', 'Origin|accept-encoding', '*'])('preserves existing Vary %s without duplicates', async (value) => {
    const response = await app.inject({ url: `/api/vary?value=${encodeURIComponent(value)}`, headers: acceptedHeaders });
    const tokens = String(response.headers.vary).split(',').map((part) => part.trim().toLowerCase());
    expect(tokens).toEqual(value === '*' ? ['*'] : value.toLowerCase().includes('accept-encoding')
      ? ['origin', 'accept-encoding'] : ['origin', 'accept-language', 'accept-encoding']);
  });

  it.each([204, 205, 304])('does not encode status %i', async (code) => {
    const response = await app.inject({ url: `/api/status/${code}`, headers: acceptedHeaders });
    expect(response.statusCode).toBe(code);
    expect(response.headers['content-encoding']).toBeUndefined();
    if (code !== 205) expect(response.rawPayload.length).toBe(0);
  });

  it('does not encode HEAD', async () => {
    const response = await app.inject({ method: 'HEAD', url: '/api/json', headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(Number(response.headers['content-length'])).toBe(jsonBytes.length);
    expect(response.rawPayload.length).toBe(0);
  });

  it.each([
    { upgrade: 'websocket', connection: 'Upgrade' },
    { connection: 'keep-alive, Upgrade' },
  ])('does not touch upgrade responses with %j', async (headers) => {
    const response = await app.inject({ url: '/api/json', headers: { ...acceptedHeaders, ...headers } });
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.rawPayload).toEqual(jsonBytes);
  });

  it('honors no-transform and existing Content-Encoding', async () => {
    const untransformed = await app.inject({ url: '/api/no-transform', headers: acceptedHeaders });
    expect(untransformed.headers['content-encoding']).toBeUndefined();
    expect(untransformed.payload).toBe(textBody);
    const encoded = await app.inject({ url: '/api/encoded', headers: { 'accept-encoding': 'gzip' } });
    expect(encoded.headers['content-encoding']).toBe('br');
    expect(encoded.rawPayload).toEqual(alreadyCompressed);
  });

  it('weakens a strong ETag when encoding changes representation bytes', async () => {
    const response = await app.inject({ url: '/api/strong-etag', headers: acceptedHeaders });
    expect(response.headers.etag).toBe('W/"original"');
  });

  it.each(['/monitor-proxy/ldoh', '/monitor-proxy-extra'])('does not encode forwarding entry %s', async (url) => {
    const response = await app.inject({ url, headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.rawPayload).toEqual(jsonBytes);
  });

  it.each(['/api/sse', '/events', '/api/trpc/usage.export', '/unknown-stream', '/web-stream'])('does not encode SSE or stream %s', async (url) => {
    const response = await app.inject({ url, headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.payload).toBe(textBody);
  });

  it('does not encode an admin download even when its payload is a disk stream', async () => {
    const response = await app.inject({ url: '/api/disk-download', headers: acceptedHeaders });
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.payload).toBe(html);
  });

  it.each(['br', 'gzip'])('compresses static files and sendFile SPA fallback with %s', async (encoding) => {
    for (const [url, contents, cache] of [
      ...Object.entries(assets).map(([name, contents]) => [`/assets/${name}`, contents, 'public, max-age=31536000, immutable']),
      ['/', html, 'no-cache'], ['/routes/deep-link', html, 'no-cache'],
    ]) {
      const response = await app.inject({ url, headers: { 'accept-encoding': encoding } });
      expect(response.statusCode, url).toBe(200);
      expect(response.headers['content-encoding'], url).toBe(encoding);
      expect(await decode(response.rawPayload, encoding), url).toEqual(Buffer.from(contents));
      expect(response.headers['content-length'], url).toBeUndefined();
      expect(response.headers['cache-control'], url).toBe(cache);
      expect(response.headers.etag, url).toMatch(/^W\//);
      expect(response.headers.vary, url).toBe('Origin, Accept-Encoding');
      expect(response.headers['accept-ranges'], url).toBeUndefined();
    }
  });

  it('preserves weak ETag revalidation, Last-Modified and cache policy across encodings', async () => {
    for (const url of ['/assets/app.js', '/routes/deep-link']) {
      const identity = await app.inject(url);
      const encoded = await app.inject({ url, headers: acceptedHeaders });
      expect(encoded.headers.etag).toBe(identity.headers.etag);
      expect(encoded.headers['last-modified']).toBe(identity.headers['last-modified']);
      for (const accept of ['br', 'gzip', 'identity']) {
        const response = await app.inject({ url, headers: { 'accept-encoding': accept, 'if-none-match': encoded.headers.etag! } });
        expect(response.statusCode).toBe(304);
        expect(response.rawPayload.length).toBe(0);
        expect(response.headers['content-encoding']).toBeUndefined();
        expect(response.headers['content-length']).toBeUndefined();
        expect(response.headers.etag).toBe(identity.headers.etag);
        expect(response.headers.vary).toBe('Origin, Accept-Encoding');
        expect(response.headers['cache-control']).toBe(identity.headers['cache-control']);
      }
    }
  });

  it('leaves small static files, HEAD and Range responses unencoded', async () => {
    const tiny = await app.inject({ url: '/tiny.txt', headers: acceptedHeaders });
    expect(tiny.headers['content-encoding']).toBeUndefined();
    expect(tiny.payload).toBe('small');
    const head = await app.inject({ method: 'HEAD', url: '/assets/app.js', headers: acceptedHeaders });
    expect(head.headers['content-encoding']).toBeUndefined();
    expect(head.rawPayload.length).toBe(0);
    expect(Number(head.headers['content-length'])).toBe(Buffer.byteLength(assets['app.js']));
    const range = await app.inject({ url: '/assets/app.js', headers: { ...acceptedHeaders, range: 'bytes=0-2047' } });
    expect(range.statusCode).toBe(206);
    expect(range.headers['content-encoding']).toBeUndefined();
    expect(range.headers['content-range']).toBe(`bytes 0-2047/${Buffer.byteLength(assets['app.js'])}`);
    expect(range.rawPayload).toEqual(Buffer.from(assets['app.js']).subarray(0, 2048));
  });

  it.each(['br', 'gzip'])('completes buffered %s compression asynchronously', async (encoding) => {
    const api = Fastify();
    onTestFinished(() => api.close());
    const completion = observeCompression(api);
    api.get('/api/json', async () => jsonBody);

    const response = await api.inject({ url: '/api/json', headers: { 'accept-encoding': encoding } });
    expect(completion()?.synchronous).toBe(false);
    expect(response.headers['content-encoding']).toBe(encoding);
    expect(await decode(response.rawPayload, encoding)).toEqual(jsonBytes);
  });

  it('delivers the first proxy chunk before the source ends and passes the stream through synchronously', async () => {
    const proxyApp = Fastify();
    const source = new PassThrough();
    const completion = observeCompression(proxyApp);
    proxyApp.get('/v1/stream', async (_request, reply) => {
      reply.type('application/json').send(source);
      source.write('first chunk');
      return reply;
    });
    try {
      const response = await proxyApp.inject({ url: '/v1/stream', headers: acceptedHeaders, payloadAsStream: true });
      const output = response.stream()[Symbol.asyncIterator]();
      const first = await output.next();
      expect(first.value.toString()).toBe('first chunk');
      expect(source.writableEnded).toBe(false);
      expect(completion()?.synchronous).toBe(true);
      expect(completion()?.body).toBe(source);
      expect(response.headers['content-encoding']).toBeUndefined();
      source.end('last chunk');
      expect((await output.next()).value.toString()).toBe('last chunk');
      expect((await output.next()).done).toBe(true);
    } finally {
      source.destroy();
      await proxyApp.close();
    }
  });
});
