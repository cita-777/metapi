import { isUtf8 } from 'node:buffer';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { mayHaveOriginalContentSite } from '../services/originalContentSites.js';
import { isRecord } from '../shared/values.js';

const originals = new WeakMap<FastifyRequest, string>();
const encoded = new WeakMap<FastifyRequest, { encoding: string; chunks: Buffer[] }>();

// 登录客户端可能压缩请求。只持有经过上传大小检查的块，解码和 JSON 校验仍照常进行。
export function captureOriginalEncoding(request: FastifyRequest, encoding: string) {
  if (!request.url.startsWith('/v1internal:') && !request.headers['chatgpt-account-id']) return;
  if (!mayHaveOriginalContentSite()) return;
  const chunks: Buffer[] = [];
  encoded.set(request, { encoding, chunks });
  return chunks;
}

export function originalRequestEncoding(request: FastifyRequest) {
  return encoded.get(request);
}

export function originalRequestText(request: FastifyRequest) {
  return originals.get(request);
}

export function registerOriginalRequestCapture(app: FastifyInstance) {
  const parse = app.getDefaultJsonParser(
    app.initialConfig.onProtoPoisoning ?? 'error',
    app.initialConfig.onConstructorPoisoning ?? 'error',
  );
  // Fastify 仍负责解码流的字节上限和 Content-Length 校验。只延长解析器输入字符串的生命周期。
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser<Buffer>('application/json', { parseAs: 'buffer' }, (request, bytes, done) => {
    const text = bytes.toString('utf8');
    parse(request, text, (error, body) => {
      if (!error && isRecord(body) && request.method === 'POST' && !request.raw.aborted
        && (!request.url.startsWith('/v1internal:') || (typeof body.project === 'string' && isRecord(body.request)))
        && !request.headers['x-metapi-responses-websocket-transport']
        && mayHaveOriginalContentSite() && isUtf8(bytes)) {
        originals.set(request, text);
      } else encoded.delete(request);
      done(error, body);
    });
  });
  const release = async (request: FastifyRequest) => {
    originals.delete(request);
    encoded.delete(request);
  };
  app.addHook('onResponse', release);
  app.addHook('onRequestAbort', release);
}
