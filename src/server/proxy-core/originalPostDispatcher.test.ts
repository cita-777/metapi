import { once } from 'node:events';
import { connect, constants, createServer, type ServerHttp2Stream } from 'node:http2';
import http2 from 'http2-wrapper';
import { fetch } from 'undici';
import { expect, it, vi } from 'vitest';
import { clientRequest } from '../../../test/fixtures/clients/index.mjs';
import { originalPostDispatcher } from './originalPostDispatcher.js';

it('取消握手不影响等待者，HTTP/2 关流不能使请求挂起或把截断的正文当作成功', async () => {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('No local port');
  const session = connect('http://127.0.0.1:' + address.port);
  const sample = clientRequest('responsesTextStream', 'gpt-4.1');
  const body = JSON.stringify(sample.body);
  const post = (signal?: AbortSignal) => fetch('https://127.0.0.1' + sample.path, {
    method: sample.method, headers: sample.headers, body, signal,
    dispatcher: originalPostDispatcher(undefined, sample.headers, body, Object.keys(sample.headers)),
  });

  // 只替换 TLS 协商和拨号，响应、流量控制和重置事件由实际的 HTTP/2 连接产生。
  const negotiation = Promise.withResolvers<http2.ResolveProtocolResult>();
  const waiting = Promise.withResolvers<void>();
  const resolve = vi.spyOn(http2.auto, 'resolveProtocol')
    .mockImplementationOnce(({ signal }) => {
      signal!.addEventListener('abort', () => negotiation.reject(new Error('aborted', { cause: signal!.reason })));
      return negotiation.promise;
    })
    .mockImplementationOnce(() => { waiting.resolve(); return negotiation.promise; })
    .mockResolvedValue({ alpnProtocol: 'h2' });
  const request = vi.spyOn(http2.globalAgent, 'request')
    .mockImplementation(async (_, _options, headers) => session.request(headers));
  const partial = Promise.withResolvers<ServerHttp2Stream>();
  let received = 0;
  server.on('request', (req, res) => {
    const { stream } = res;
    req.on('end', () => {
      if (++received === 1) stream.close(constants.NGHTTP2_NO_ERROR);
      else if (received === 2) {
        res.write(body);
        partial.resolve(stream);
      } else res.writeHead(204).end();
    });
    req.resume();
  });
  try {
    const controller = new AbortController();
    const first = post(controller.signal);
    const peer = post();
    await waiting.promise;
    controller.abort();
    await expect(first).rejects.toThrow();
    await expect(peer).rejects.toThrow();
    expect(received).toBe(1);
    const reader = (await post()).body!.getReader();
    expect((await reader.read()).done).toBe(false);
    (await partial.promise).close(constants.NGHTTP2_CANCEL);
    await expect(reader.read()).rejects.toThrow();
    expect((await post()).status).toBe(204);
    expect(received).toBe(3);
  } finally {
    request.mockRestore();
    resolve.mockRestore();
    session.destroy();
    server.close();
  }
});
