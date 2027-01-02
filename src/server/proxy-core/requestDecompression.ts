import { pipeline, Transform, type TransformCallback } from 'node:stream';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { getContentDecoder, getContentEncodings } from '../shared/contentEncoding.js';
import { isRecord } from '../shared/values.js';
import { beginEncodedRequest, isManagedProxySurface, proxyErrorPayload } from './logicalRequestLifecycle.js';
import { captureOriginalEncoding } from './originalRequestCapture.js';

const MAX_CONTENT_ENCODINGS = 4;
const bodyErrors = {
  400: { code: 'invalid_request_body', message: 'Invalid compressed request or JSON body' },
  413: { code: 'request_too_large', message: 'Request body too large' },
  415: { code: 'unsupported_content_encoding', message: 'Unsupported Content-Encoding' },
};

function bodyError(statusCode: keyof typeof bodyErrors) {
  return Object.assign(new Error(bodyErrors[statusCode].message), { statusCode });
}

export function getProxyJsonEncoding(request: FastifyRequest) {
  const encoding = request.headers['content-encoding'];
  if (!encoding || request.method !== 'POST' || request.mediaType !== 'application/json') return null;
  return isManagedProxySurface(request.method, request.routeOptions.url ?? '') ? encoding : null;
}

class LimitedBody extends Transform {
  bytes = 0;

  constructor(private readonly limit: number, private readonly encoded?: LimitedBody, private readonly original?: Buffer[]) {
    super();
  }

  // Fastify 用原始上传字节数核对 Content-Length，解码后的长度单独计数。
  get receivedEncodedLength() {
    return this.encoded?.bytes ?? this.bytes;
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, done: TransformCallback) {
    this.bytes += chunk.length;
    if (this.bytes > this.limit) {
      done(bodyError(413));
      return;
    }
    this.original?.push(chunk);
    done(null, chunk);
  }
}

export function registerProxyRequestDecompression(
  app: FastifyInstance,
  onParsed: (request: FastifyRequest, reply: FastifyReply) => Promise<void>,
) {
  const decoding = new WeakMap<FastifyRequest, LimitedBody | null>();

  app.addHook('preParsing', (request, reply, payload, done) => {
    const encoding = getProxyJsonEncoding(request);
    if (!encoding) return done();
    if (request.raw.aborted || reply.raw.destroyed) {
      reply.hijack();
      return;
    }
    const signal = beginEncodedRequest(request, reply);
    if (signal?.aborted) return;
    decoding.set(request, null);
    const limit = request.routeOptions.bodyLimit;
    const encodings = getContentEncodings(encoding);
    if (encodings.length > MAX_CONTENT_ENCODINGS || Number(request.headers['content-length']) > limit) {
      return done(bodyError(413));
    }
    const decoders = encodings.reverse().filter((encoding) => encoding !== 'identity').map(getContentDecoder);
    if (!decoders.every((decoder) => decoder !== undefined)) {
      return done(bodyError(415));
    }
    if (!decoders.length) return done();

    const input = new LimitedBody(limit, undefined, captureOriginalEncoding(request, encoding));
    const streams: Transform[] = [input];
    let output = input;
    for (const createDecoder of decoders) {
      output = new LimitedBody(limit, input);
      streams.push(createDecoder({ rejectGarbageAfterEnd: true }), output);
    }
    decoding.set(request, output);

    // pipeline 出错会销毁其所有流。将原始请求留在管道外，以便仍能返回 400/413。
    // 截止时间的响应由逻辑请求统一发送，避免解析器再发一次错误。
    const abort = () => output.destroy(signal?.aborted ? undefined : new Error('Request interrupted'));
    signal?.addEventListener('abort', abort, { once: true });
    payload.once('error', abort);
    reply.raw.once('close', abort);
    pipeline(streams, () => {
      signal?.removeEventListener('abort', abort);
      payload.off('error', abort);
      reply.raw.off('close', abort);
      payload.unpipe(input);
    });
    payload.pipe(input);
    done(null, output);
  });

  app.addHook('preValidation', (request, reply, done) => {
    const decoded = decoding.get(request);
    if (decoded === undefined) return done();
    decoding.delete(request);
    delete request.headers['content-encoding'];
    if (decoded) {
      delete request.headers['transfer-encoding'];
      request.headers['content-length'] = String(decoded.bytes);
    }
    onParsed(request, reply).then(() => done(), done);
  });

  app.setErrorHandler((error, request, reply) => {
    if (!decoding.delete(request) || !isRecord(error)) throw error;
    if (reply.raw.destroyed || request.raw.aborted) {
      reply.hijack();
      return;
    }
    const { statusCode } = error;
    if (statusCode !== 400 && statusCode !== 413 && statusCode !== 415) throw error;
    reply.header('connection', 'close').code(statusCode).send(proxyErrorPayload(request, {
      statusCode, ...bodyErrors[statusCode], type: 'invalid_request_error',
      geminiStatus: statusCode === 413 ? 'RESOURCE_EXHAUSTED' : 'INVALID_ARGUMENT',
    }));
  });
}
