import { request as httpRequest, type ClientRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { constants, type Http2Session, type ClientHttp2Stream } from 'node:http2';
import { isIP } from 'node:net';
import http2 from 'http2-wrapper';
import { errors, getGlobalDispatcher, type Dispatcher } from 'undici';

// 沿用 Undici 的连接、响应头和正文空闲默认值。收到 SETTINGS 后连接可长期复用。
const connectTimeout = 10_000;
const responseTimeout = 300_000;
const h2Agent = new http2.Agent({ timeout: connectTimeout });
h2Agent.on('session', (session: Http2Session) => session.setTimeout(0));

// 单个流慢时保留同连接上的其他流。多条流同时超时也只探测一次，剔除没有收到 FIN/RST 的失联连接。
const checking = new WeakSet<Http2Session>();
function checkSession(session: Http2Session) {
  if (session.destroyed || session.closed || checking.has(session)) return;
  checking.add(session);
  const deadline = setTimeout(() => session.destroy(), connectTimeout).unref();
  session.ping(error => {
    clearTimeout(deadline);
    checking.delete(session);
    if (error && !session.closed) session.destroy();
  });
}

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

async function postDirect(
  url: URL, options: Dispatcher.DispatchOptions, post: OriginalPost, handler: Dispatcher.DispatchHandlers,
) {
  const { path } = options;
  const connection = post.order.some(name => name.toLowerCase() === 'connection');
  let pending = url.protocol === 'https:' && !connection ? new AbortController() : undefined;
  let cancelled: Error | undefined;
  let active: ClientRequest | ClientHttp2Stream | undefined;
  let finished = false;
  let timer: NodeJS.Timeout | undefined;
  function arm(ms: number, ErrorType: new () => Error) {
    clearTimeout(timer);
    timer = ms && !finished ? setTimeout(() => abort(new ErrorType()), ms).unref() : undefined;
  }
  const waitHeaders = () => arm(options.headersTimeout ?? responseTimeout, errors.HeadersTimeoutError);
  function fail(error: Error) {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    handler.onError?.(error);
  }
  function finish() {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    handler.onComplete?.([]);
  }
  function stopTransport(error: Error) {
    if (active && 'rstCode' in active) {
      const { session } = active;
      active.close(constants.NGHTTP2_CANCEL);
      if (session && (error instanceof errors.HeadersTimeoutError || error instanceof errors.BodyTimeoutError)) {
        checkSession(session);
      }
    } else active?.destroy(error);
  }
  function abort(error = new Error('Request aborted')) {
    if (finished) return;
    cancelled = error;
    pending?.abort(cancelledHandshake);
    stopTransport(error);
    fail(error);
  }

  // HTTP/2 的兼容响应可能在 RST_STREAM 后正常触发 end，直接读取流的结束状态。
  function relay(stream: IncomingMessage | ClientHttp2Stream, status: number, raw: string[]) {
    const waitBody = () => arm(options.bodyTimeout ?? responseTimeout, errors.BodyTimeoutError);
    const resume = () => { waitBody(); stream.resume(); };
    handler.onResponseStarted?.();
    waitBody();
    handler.onHeaders?.(status, responseHeaders(raw), resume, 'statusMessage' in stream ? stream.statusMessage ?? '' : '');
    stream.on('data', (chunk: Buffer) => {
      if (handler.onData?.(chunk) === false) {
        // 下游背压期间没有向上游要数据，不能算作上游停顿。
        clearTimeout(timer);
        stream.pause();
      } else timer?.refresh();
    });
    stream.once('aborted', () => fail(new Error('Upstream response aborted')));
    stream.once('end', () => {
      if ('rstCode' in stream && stream.rstCode) fail(new Error('Upstream response reset'));
      else finish();
    });
  }

  handler.onConnect?.(abort);
  const host = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
  const servername = isIP(host) ? '' : host;
  let negotiated: http2.ResolveProtocolResult['socket'];
  try {
    arm(connectTimeout, errors.ConnectTimeoutError);
    const protocol = pending ? await negotiate(url, host, servername, pending.signal) : undefined;
    // 协商后的连接可能已经供其他流使用，只销毁当前请求。
    pending = undefined;
    negotiated = protocol?.socket;
    if (cancelled) throw cancelled;
    const h2 = protocol?.alpnProtocol === 'h2';
    const body = h2 ? post.body : Buffer.from(post.body);
    const headers = orderedHeaders(post, url, path, h2, connection, Buffer.byteLength(body));
    if (h2) {
      waitHeaders();
      const stream = await h2Agent.request(url, {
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
      stream.once('response', (reply, _flags, raw) => relay(stream, reply[':status']!, raw));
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
      request.once('socket', socket => {
        if (socket.connecting) socket.once(url.protocol === 'https:' ? 'secureConnect' : 'connect', waitHeaders);
        else waitHeaders();
      });
      request.once('error', fail);
      request.once('response', response => {
        response.once('error', fail);
        relay(response, response.statusCode!, response.rawHeaders);
      });
    }
    if (cancelled) stopTransport(cancelled);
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
      void postDirect(new URL(options.origin), options, { order, headers, body }, handler)
        .catch(error => handler.onError?.(error));
      return true;
    }
    // 已配置代理时保留原有传输，只去掉 fetch 补入的浏览器默认值。
    return dispatch({ ...options, headers, body }, handler);
  });
}
