import { isUtf8 } from 'node:buffer';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { mayHaveOriginalContentSite } from '../services/originalContentSites.js';
import { isRecord } from '../shared/values.js';

const originals = new WeakMap<FastifyRequest, string>();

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
        && !request.url.startsWith('/v1internal:') && !request.headers['x-metapi-responses-websocket-transport']
        && mayHaveOriginalContentSite() && isUtf8(bytes)) {
        originals.set(request, text);
      }
      done(error, body);
    });
  });
  app.addHook('onResponse', async (request) => { originals.delete(request); });
  app.addHook('onRequestAbort', async (request) => { originals.delete(request); });
}
