import { request as httpRequest, type ClientRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import type { ClientHttp2Stream } from 'node:http2';
import { isIP } from 'node:net';
import http2 from 'http2-wrapper';
import { getGlobalDispatcher, type Dispatcher } from 'undici';

type OriginalPost = { order: string[]; headers: Record<string, string>; body: string };

// 只沿用字段名的大小写和顺序。值来自已过滤、合并站点配置后的请求，每个字段只发送一次。
function orderedHeaders(post: OriginalPost, url: URL, path: string, h2: boolean, connection: boolean, size: number) {
  const headers: Record<string, string> = Object.create(null);
  const fields: Record<string, string> = { ...post.headers, 'content-length': String(size) };
  if (h2) {
    // 伪头在所有普通字段之前。公开 Gemini 和 Responses 客户端使用不同顺序，值都来自本次上游请求。
    const authority = fields.host ?? url.host;
    Object.assign(headers, fields['x-goog-api-client'] && fields['x-goog-api-key']
      ? { ':authority': authority, ':method': 'POST', ':path': path, ':scheme': 'https' }
      : { ':method': 'POST', ':scheme': 'https', ':authority': authority, ':path': path });
    delete fields.host;
  } else {
    fields.host ??= url.host;
    if (connection) fields.connection = 'keep-alive';
  }
  for (const name of post.order) {
    const key = name.toLowerCase();
    if (!Object.hasOwn(fields, key)) continue;
    headers[h2 ? key : name] = fields[key];
    delete fields[key];
  }
  return Object.assign(headers, fields);
}

function responseHeaders(raw: string[]): Buffer[] {
  const result: Buffer[] = [];
  for (let i = 0; i < raw.length; i += 2) {
    if (!raw[i].startsWith(':')) result.push(Buffer.from(raw[i], 'latin1'), Buffer.from(raw[i + 1], 'latin1'));
  }
  return result;
}

// HTTP/2 的兼容响应可能在 RST_STREAM 后正常触发 end。直接读取流的结束状态，再交给 fetch 解压。
function relayResponse(
  stream: IncomingMessage | ClientHttp2Stream, status: number, rawHeaders: string[],
  handler: Dispatcher.DispatchHandlers, fail: (error: Error) => void, finish: () => void,
) {
  handler.onResponseStarted?.();
  handler.onHeaders?.(status, responseHeaders(rawHeaders), () => stream.resume(),
    'statusMessage' in stream ? stream.statusMessage ?? '' : '');
  stream.on('data', (chunk: Buffer) => {
    if (handler.onData?.(chunk) === false) stream.pause();
  });
  stream.once('aborted', () => fail(new Error('Upstream response aborted')));
  stream.once('end', () => {
    if ('rstCode' in stream && stream.rstCode) fail(new Error('Upstream response reset'));
    else finish();
  });
}

const cancelledHandshake = new Error('TLS negotiation cancelled');

async function negotiate(url: URL, host: string, servername: string, signal: AbortSignal) {
  const options = { host, port: Number(url.port || 443), servername, signal,
    ALPNProtocols: ['h2', 'http/1.1'], resolveSocket: true };
  // 同一地址的首次握手由库合并。发起方取消时，仍在等待的请求可以重新协商，此时还没有发出 POST。
  while (true) {
    signal.throwIfAborted();
    try {
      return await http2.auto.resolveProtocol(options);
    } catch (error) {
      if (!(error instanceof Error) || error.cause !== cancelledHandshake) throw error;
    }
  }
}

async function postDirect(url: URL, path: string, post: OriginalPost, handler: Dispatcher.DispatchHandlers) {
  const connection = post.order.some(name => name.toLowerCase() === 'connection');
  let pending = url.protocol === 'https:' && !connection ? new AbortController() : undefined;
  let cancelled: Error | undefined;
  let active: ClientRequest | ClientHttp2Stream | undefined;
  let finished = false;
  function fail(error: Error) {
    if (finished) return;
    finished = true;
    handler.onError?.(error);
  }
  function finish() {
    if (finished) return;
    finished = true;
    handler.onComplete?.([]);
  }
  handler.onConnect?.((error = new Error('Request aborted')) => {
    if (finished) return;
    cancelled = error;
    pending?.abort(cancelledHandshake);
    active?.destroy(error);
  });
  const host = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
  const servername = isIP(host) ? '' : host;
  const protocol = pending ? await negotiate(url, host, servername, pending.signal) : undefined;
  // 协商后的连接可能已经供其他流使用。只销毁当前请求，不再触发连接上的取消信号。
  pending = undefined;
  let negotiated = protocol?.socket;
  try {
    if (cancelled) throw cancelled;
    const h2 = protocol?.alpnProtocol === 'h2';
    const body = h2 ? post.body : Buffer.from(post.body);
    const headers = orderedHeaders(post, url, path, h2, connection, Buffer.byteLength(body));
    if (h2) {
      const stream = await http2.globalAgent.request(url, {
        servername,
        createConnection: (_origin, sessionOptions) => {
          if (!negotiated) return http2.Agent.connect(url, sessionOptions);
          const socket = negotiated;
          negotiated = undefined;
          return socket;
        },
      }, headers);
      active = stream;
      stream.once('error', fail);
      stream.once('response', (reply, _flags, raw) => relayResponse(stream, reply[':status']!, raw, handler, fail, finish));
      stream.once('close', () => {
        // 跳过响应头直接 RST_STREAM(NO_ERROR) 时 readableEnded 也可能为真。
        if (!finished) fail(new Error('Upstream response closed'));
      });
    } else {
      const init = { path, method: 'POST', setDefaultHeaders: false, headers, ALPNProtocols: ['http/1.1'] };
      const request = url.protocol === 'http:' ? httpRequest(url, init)
        : protocol?.socket ? await http2.auto(url, { ...init, resolveProtocol: async () => protocol })
          : httpsRequest(url, init);
      negotiated = undefined;
      active = request;
      request.once('error', fail);
      request.once('response', response => {
        response.once('error', fail);
        relayResponse(response, response.statusCode!, response.rawHeaders, handler, fail, finish);
      });
    }
    if (cancelled) active.destroy(cancelled);
    else active.end(body);
  } catch (error) {
    active?.destroy();
    fail(error as Error);
  } finally {
    // ALPN 完成时连接池可能已经有可复用的连接。
    negotiated?.destroy();
  }
}

export function originalPostDispatcher(
  proxy: Dispatcher | undefined, headers: Record<string, string>, body: string, order?: string[],
) {
  const agent = proxy ?? getGlobalDispatcher();
  let first = true;
  return agent.compose(dispatch => (options, handler) => {
    // 只替换首次 POST，不能把凭据重新加到重定向请求上。
    if (!first || options.method !== 'POST') return dispatch(options, handler);
    first = false;
    if (!proxy && order && options.origin) {
      void postDirect(new URL(options.origin), options.path, { order, headers, body }, handler)
        .catch(error => handler.onError?.(error));
      return true;
    }
    // 已配置代理时保留原有传输，只去掉 fetch 补入的浏览器默认值。
    return dispatch({ ...options, headers, body }, handler);
  });
}
