import { ReadStream } from 'node:fs';
import { pipeline } from 'node:stream';
import {
  brotliCompress,
  constants,
  createBrotliCompress,
  createGzip,
  gzip,
} from 'node:zlib';
import type { FastifyReply, onSendHookHandler } from 'fastify';
import { isApiPath, isProxyApiPath, normalizeRequestPath } from './apiPath.js';

const MIN_COMPRESSION_BYTES = 1024;
const BROTLI_OPTIONS = { params: { [constants.BROTLI_PARAM_QUALITY]: 4 } };
const GZIP_OPTIONS = { level: 6 };
type Encoding = 'br' | 'gzip';

const bufferedJsonReplies = new WeakSet<FastifyReply>();
const NO_TRANSFORM = /(?:^|,)\s*no-transform\s*(?:,|$)/i;

/** 只允许已完整序列化为 JSON 的管理查询。不能根据 URL 或 MIME 类型推断一个流可以读完。 */
export function allowBufferedJsonCompression(reply: FastifyReply) {
  bufferedJsonReplies.add(reply);
}

function negotiateEncoding(header: string | undefined): Encoding | null {
  if (!header?.trim()) return null;
  const qualities = new Map<string, number>();
  for (const entry of header.split(',')) {
    const [name, ...parameters] = entry.trim().toLowerCase().split(';');
    const coding = name.trim();
    let quality = 1;
    for (const parameter of parameters) {
      const [key, value] = parameter.trim().split('=');
      if (key.trim() !== 'q') continue;
      quality = /^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/.test(value?.trim() ?? '')
        ? Number(value.trim())
        : 0;
    }
    // A repeated token must not undo an explicit exclusion.
    qualities.set(coding, Math.min(qualities.get(coding) ?? 1, quality));
  }
  const br = qualities.get('br') ?? qualities.get('*') ?? 0;
  const gzipQuality = qualities.get('gzip') ?? qualities.get('*') ?? 0;
  const preferredQuality = Math.max(br, gzipQuality);
  // Implicit identity is a fallback; an explicit higher preference wins.
  if (preferredQuality === 0 || (qualities.get('identity') ?? 0) > preferredQuality) return null;
  return br >= gzipQuality ? 'br' : 'gzip';
}

function isForwardedPath(path: string): boolean {
  return isProxyApiPath(path) || path.startsWith('/monitor-proxy');
}

function isCompressibleType(header: unknown): boolean {
  const mime = String(header ?? '').split(';', 1)[0].trim().toLowerCase();
  if (mime === 'text/event-stream') return false;
  return mime.startsWith('text/')
    || /^application\/(?:[\w.+-]+\+)?(?:json|xml)$/.test(mime)
    || /^application\/(?:javascript|x-javascript)$/.test(mime)
    || mime === 'image/svg+xml';
}

function appendVary(reply: FastifyReply): void {
  const existing = reply.getHeader('vary');
  const value = Array.isArray(existing) ? existing.join(', ') : String(existing ?? '');
  const fields = value.split(',').map((field) => field.trim().toLowerCase());
  if (fields.includes('*') || fields.includes('accept-encoding')) return;
  reply.header('vary', value ? `${value}, Accept-Encoding` : 'Accept-Encoding');
}

function setCompressedHeaders(reply: FastifyReply, encoding: Encoding): void {
  reply.header('content-encoding', encoding);
  reply.removeHeader('content-length');
  reply.removeHeader('accept-ranges');
  // Static files already have weak validators. A strong identity validator
  // cannot describe the encoded bytes, but remains valid as a weak validator.
  const etag = reply.getHeader('etag');
  if (typeof etag === 'string' && etag.startsWith('"')) reply.header('etag', `W/${etag}`);
}

// tRPC 把已序列化的查询结果包在 Response 里。Fastify 在 onSend 之后才会取出
// 其中的响应头（包括已合并的 Vary），所以这里连同正文一起解包。
function unwrapBufferedJson(reply: FastifyReply, payload: unknown) {
  if (!bufferedJsonReplies.has(reply) || !(payload instanceof Response) || payload.status !== 200 || !payload.body) return;
  const { headers } = payload;
  if (headers.get('content-type') !== 'application/json' || headers.has('transfer-encoding')
    || headers.has('content-encoding') || headers.has('content-range')
    || NO_TRANSFORM.test(headers.get('cache-control') ?? '')) return;
  for (const [name, value] of headers) reply.header(name, value);
  return payload;
}

/** Register directly on the root instance, before API and static plugins. */
export const responseCompressionHook: onSendHookHandler = (request, reply, payload, done) => {
  const path = normalizeRequestPath(request.url);
  const matchedPath = normalizeRequestPath(request.routeOptions.url);
  if (isForwardedPath(path) || isForwardedPath(matchedPath)
    || request.headers.upgrade
    || /(?:^|,)\s*upgrade\s*(?:,|$)/i.test(request.headers.connection ?? '')
    || reply.hasHeader('content-encoding')
    || NO_TRANSFORM.test(String(reply.getHeader('cache-control') ?? ''))) {
    done(null, payload);
    return;
  }

  // @fastify/static removes Content-Type on a 304. Keep the same Vary as 200
  // without starting a compressor or changing the existing validator.
  if (reply.statusCode === 304) {
    appendVary(reply);
    done(null, payload);
    return;
  }

  const json = unwrapBufferedJson(reply, payload);
  const buffered = typeof payload === 'string' || Buffer.isBuffer(payload);
  // 除了上面显式标记的 JSON，只处理普通字节和静态文件，不读取 CSV、SSE 或任意流。
  const staticStream = payload instanceof ReadStream && !isApiPath(path) && !isApiPath(matchedPath);
  if ((!buffered && !staticStream && !json) || !isCompressibleType(reply.getHeader('content-type'))) {
    done(null, payload);
    return;
  }
  appendVary(reply);
  const size = buffered ? Buffer.byteLength(payload) : Number(reply.getHeader('content-length'));
  if (request.method === 'HEAD' || reply.statusCode < 200
    || [204, 205, 206].includes(reply.statusCode)
    || request.headers.range || reply.hasHeader('content-range')
    || size < MIN_COMPRESSION_BYTES) {
    done(null, json?.body ?? payload);
    return;
  }
  const encoding = negotiateEncoding(request.headers['accept-encoding']);
  if (!encoding) {
    done(null, json?.body ?? payload);
    return;
  }

  if (payload instanceof ReadStream) {
    const compressed = encoding === 'br' ? createBrotliCompress(BROTLI_OPTIONS) : createGzip(GZIP_OPTIONS);
    setCompressedHeaders(reply, encoding);
    // Do not await completion: Fastify consumes the output with backpressure.
    // pipeline propagates source errors and downstream cancellation both ways;
    // Fastify observes errors on the returned stream.
    pipeline(payload, compressed, () => {});
    done(null, compressed);
    return;
  }

  const onCompressed = (error: Error | null, compressed: Buffer) => {
    if (error) {
      done(error);
      return;
    }
    setCompressedHeaders(reply, encoding);
    reply.header('content-length', compressed.length);
    done(null, compressed);
  };
  const compress = (body: string | Buffer) => {
    if (encoding === 'br') brotliCompress(body, BROTLI_OPTIONS, onCompressed);
    else gzip(body, GZIP_OPTIONS, onCompressed);
  };
  if (buffered) {
    compress(payload);
  } else if (json) {
    // 只在协商到编码后读取。没有 Content-Length 时仍按实际 UTF-8 字节数判断。
    json.arrayBuffer().then((bytes) => {
      const body = Buffer.from(bytes);
      if (body.length < MIN_COMPRESSION_BYTES) done(null, body);
      else compress(body);
    }, done);
  }
};
