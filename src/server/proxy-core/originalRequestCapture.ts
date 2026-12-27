import { isUtf8 } from 'node:buffer';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { hasOriginalContentSite } from '../services/siteProxy.js';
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
      if (error || !isRecord(body) || request.method !== 'POST'
        || request.url.startsWith('/v1internal:') || request.headers['x-metapi-responses-websocket-transport']) return done(error, body);
      void hasOriginalContentSite().then((enabled) => {
        if (enabled && !request.raw.aborted && isUtf8(bytes)) originals.set(request, text);
        done(null, body);
      }, () => done(null, body));
    });
  });
  app.addHook('onResponse', async (request) => { originals.delete(request); });
  app.addHook('onRequestAbort', async (request) => { originals.delete(request); });
}
