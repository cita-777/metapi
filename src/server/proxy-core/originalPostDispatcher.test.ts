import { once } from 'node:events';
import { connect, constants, createServer, type ServerHttp2Stream } from 'node:http2';
import http2 from 'http2-wrapper';
import { fetch, request as send } from 'undici';
import { expect, it, vi } from 'vitest';
import { clientRequest } from '../../../test/fixtures/clients/index.mjs';
import { originalPostDispatcher } from './originalPostDispatcher.js';

it('等待响应头和正文分别计时，单个 HTTP/2 流停顿不影响同一连接上的其他流', async () => {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('No local port');
  const session = connect('http://127.0.0.1:' + address.port);
  const sample = clientRequest('responsesTextStream', 'gpt-4.1');
  const body = JSON.stringify(sample.body);
  const post = (signal?: AbortSignal) => send('https://127.0.0.1' + sample.path, {
    method: 'POST', headers: sample.headers, body, signal, headersTimeout: 40, bodyTimeout: 20,
    dispatcher: originalPostDispatcher(undefined, sample.headers, body, Object.keys(sample.headers)),
  });
  const resolve = vi.spyOn(http2.auto, 'resolveProtocol').mockResolvedValue({ alpnProtocol: 'h2' });
  const request = vi.spyOn(http2.Agent.prototype, 'request').mockImplementation(async (_, _options, headers) => session.request(headers));
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    const first = once(server, 'stream');
    const headers = expect(post()).rejects.toMatchObject({ code: 'UND_ERR_HEADERS_TIMEOUT' });
    const [unanswered] = await first;
    const unansweredClosed = once(unanswered, 'close');
    const second = once(server, 'stream');
    const waiting = post();
    const [stream] = await second;
    const partialClosed = once(stream, 'close');
    stream.respond({ ':status': 200 });
    stream.write('part');
    const partial = await waiting;
    const bodyError = expect(partial.body.text()).rejects.toMatchObject({ code: 'UND_ERR_BODY_TIMEOUT' });
    const third = once(server, 'stream');
    const peer = post();
    const [other] = await third;
    await vi.advanceTimersByTimeAsync(20);
    await bodyError;
    other.respond({ ':status': 200 });
    other.end('complete');
    expect(await (await peer).body.text()).toBe('complete');
    await vi.advanceTimersByTimeAsync(20);
    await headers;
    await Promise.all([unansweredClosed, partialClosed]);
    expect([unanswered.rstCode, stream.rstCode]).toEqual([constants.NGHTTP2_CANCEL, constants.NGHTTP2_CANCEL]);
    // 在超时探测后再发一帧，等待前面的 ACK 处理完。
    await new Promise<void>((resolve, reject) => session.ping(error => error ? reject(error) : resolve()));
    expect(session.destroyed).toBe(false);
    expect(vi.getTimerCount()).toBe(0);

    // 首字等待或客户端取消早于传输层超时，同样要检查连接。并发取消只探测一次。
    const ping = vi.spyOn(session, 'ping').mockReturnValue(true);
    const fourth = once(server, 'stream');
    const controller = new AbortController();
    const firstLost = expect(post(controller.signal)).rejects.toThrow('cancelled');
    await fourth;
    const fifth = once(server, 'stream');
    const secondLost = expect(post(controller.signal)).rejects.toThrow('cancelled');
    await fifth;
    controller.abort(new Error('cancelled'));
    await vi.runAllTimersAsync();
    await Promise.all([firstLost, secondLost]);
    expect(ping).toHaveBeenCalledOnce();
    expect(session.destroyed).toBe(true);
    ping.mockRestore();
  } finally {
    request.mockRestore();
    resolve.mockRestore();
    vi.useRealTimers();
    session.destroy();
    server.close();
  }
});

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
  const request = vi.spyOn(http2.Agent.prototype, 'request')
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
