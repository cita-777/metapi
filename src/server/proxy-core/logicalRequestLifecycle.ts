import type { ProxyDispatchTrace } from './proxyDispatchTrace.js';
import type { WebsocketTurn } from './responsesContinuation.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { config } from '../config.js';
import type { ProxyAuthContext } from '../middleware/auth.js';
import type { tokenRouter } from '../services/tokenRouter.js';

export type RequestTerminationCause = 'completed' | 'upstream_error' | 'client_abort' | 'timeout' | 'rejected';

export class LogicalRequestError extends Error {
  constructor(readonly cause: 'client_abort' | 'timeout' | 'rejected') {
    super(cause === 'timeout' ? 'Proxy request deadline exceeded' : cause === 'rejected' ? 'Proxy busy: global concurrency limit reached' : 'Downstream client disconnected');
    this.name = 'LogicalRequestError';
  }
  get statusCode() {
    if (this.cause === 'timeout') return 504;
    return this.cause === 'rejected' ? 429 : 499;
  }
}

export type LogicalRequestLifecycle = ReturnType<typeof createLogicalRequestLifecycle>;
type WebsocketHttpFallback = {
  clientBody: Record<string, unknown>;
  previousResponseNotFound?: boolean;
  continuationFailureLogged?: boolean;
  onDispatch: (body: Record<string, unknown>) => void;
  selectChannel: (selected: NonNullable<Awaited<ReturnType<typeof tokenRouter.selectChannel>>>) => WebsocketTurn;
};
const context = new AsyncLocalStorage<LogicalRequestLifecycle>();
type HttpRequestState = {
  lifecycle: LogicalRequestLifecycle;
  handlerRunning?: boolean;
  responseFinished?: boolean;
};
const requests = new WeakMap<FastifyRequest, HttpRequestState>();
let activeRequests = 0;

export function createLogicalRequestLifecycle(auth?: ProxyAuthContext, websocketTrace?: ProxyDispatchTrace) {
  const controller = new AbortController();
  const admitted = config.proxyGlobalConcurrencyLimit === 0 || activeRequests < config.proxyGlobalConcurrencyLimit;
  const state: { cause?: RequestTerminationCause; released: boolean; failureAlerted: boolean; timer?: ReturnType<typeof setTimeout> } = { released: false, failureAlerted: false };
  const nestedHandlers = new Set<Promise<unknown>>();
  const maxChannelAttempts = config.proxyMaxChannelAttempts;
  const deadlineAt = config.proxyRequestTimeoutSec > 0 ? Date.now() + config.proxyRequestTimeoutSec * 1000 : null;
  const terminate = (cause: RequestTerminationCause) => {
    if (state.cause) return;
    state.cause = cause;
    if (cause === 'timeout' || cause === 'client_abort' || cause === 'rejected') {
      controller.abort(new LogicalRequestError(cause));
    }
  };
  if (admitted) activeRequests += 1;
  if (!admitted) terminate('rejected');
  if (admitted && deadlineAt !== null) {
    state.timer = setTimeout(() => terminate('timeout'), Math.max(0, deadlineAt - Date.now()));
    state.timer.unref();
  }
  return {
    auth,
    websocketTrace,
    websocketFallback: undefined as WebsocketHttpFallback | undefined,
    signal: controller.signal,
    admitted,
    deadlineAt,
    maxChannelAttempts,
    get active() { return !state.released; },
    get cause() { return state.cause; },
    terminate,
    async runNestedHandler<T>(handler: () => T | Promise<T>): Promise<T> {
      const running = Promise.resolve().then(handler);
      nestedHandlers.add(running);
      try {
        return await running;
      } finally {
        nestedHandlers.delete(running);
      }
    },
    async waitForNestedHandlers() {
      while (nestedHandlers.size) await Promise.allSettled(nestedHandlers);
    },
    claimFailureAlert() {
      if (state.failureAlerted || state.cause === 'client_abort' || state.cause === 'completed') return false;
      state.failureAlerted = true;
      return true;
    },
    release() {
      if (state.released) return;
      state.released = true;
      clearTimeout(state.timer);
      if (admitted) activeRequests -= 1;
    },
  };
}

export function getCurrentRequestLifecycle() {
  return context.getStore();
}

export function getRequestTerminationCause(request?: FastifyRequest) {
  return (request ? requests.get(request)?.lifecycle : context.getStore())?.cause;
}

export function runWithLogicalRequest<T>(lifecycle: LogicalRequestLifecycle, operation: () => T): T {
  return context.run(lifecycle, operation);
}

export function runOutsideLogicalRequest<T>(operation: () => T): T {
  return context.exit(operation);
}

export function throwIfRequestTerminated() {
  context.getStore()?.signal.throwIfAborted();
}

export function combineRequestSignal(signal?: AbortSignal | null): AbortSignal | undefined {
  const current = context.getStore()?.signal;
  if (!current) return signal ?? undefined;
  current.throwIfAborted();
  return signal && signal !== current ? AbortSignal.any([signal, current]) : current;
}

export function requestCanRetry() {
  return !context.getStore()?.cause;
}

export async function awaitRequestOperation<T>(operation: () => Promise<T>, signal = combineRequestSignal()): Promise<T> {
  if (!signal) return operation();
  signal.throwIfAborted();
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    void Promise.resolve().then(() => {
      signal.throwIfAborted();
      return operation();
    }).then((result) => {
      signal.removeEventListener('abort', onAbort);
      resolve(result);
    }, (error: unknown) => {
      signal.removeEventListener('abort', onAbort);
      reject(error);
    });
  });
}

function isGeminiRoute(request: FastifyRequest) {
  return /^\/(?:v1beta|gemini|v1internal)/.test(request.routeOptions.url ?? '');
}

export function proxyErrorPayload(request: FastifyRequest, error: {
  statusCode: number; message: string; type: string; code: string; geminiStatus: string;
}) {
  const path = request.routeOptions.url ?? '';
  if (path.startsWith('/v1/messages')) return { type: 'error', error: { type: error.type, message: error.message } };
  if (isGeminiRoute(request)) {
    return { error: { code: error.statusCode, message: error.message, status: error.geminiStatus } };
  }
  return { error: { type: error.type, code: error.code, message: error.message } };
}

const originalStreams = new WeakSet<FastifyReply>();

export function markOriginalStream(reply: FastifyReply) {
  originalStreams.add(reply);
}

function endAbortedResponse(request: FastifyRequest, reply: FastifyReply, error: LogicalRequestError) {
  if (reply.raw.writableEnded || reply.raw.destroyed || error.cause === 'client_abort') return;
  const payload = proxyErrorPayload(request, {
    statusCode: error.statusCode, message: error.message, code: error.cause,
    type: error.cause === 'rejected' ? 'rate_limit_error' : 'timeout_error',
    geminiStatus: error.cause === 'rejected' ? 'RESOURCE_EXHAUSTED' : 'DEADLINE_EXCEEDED',
  });
  if (!reply.raw.headersSent) {
    if (request.raw.complete === false) reply.header('connection', 'close');
    void reply.code(error.statusCode).send(payload);
    return;
  }
  // 已经输出的 Gemini 帧和原样响应不能再拼接代理生成的错误事件。
  if (originalStreams.has(reply) || isGeminiRoute(request)) {
    reply.raw.destroy();
    return;
  }
  const contentType = String(reply.raw.getHeader('content-type') ?? '');
  if (contentType.includes('text/event-stream')) {
    reply.raw.end(`event: error\ndata: ${JSON.stringify(payload)}\n\n`);
    return;
  }
  reply.raw.destroy(error);
}

export function isManagedProxySurface(method: string | string[], url: string) {
  if (url === '/v1/models' || /^\/v1\/files(?:\/|$)/.test(url)) return false;
  const methods = Array.isArray(method) ? method : [method];
  if (methods.every((item) => item === 'GET' || item === 'HEAD') && /^\/(?:v1\/)?responses(?:\/|$)/.test(url)) return false;
  if (url === '/v1/images/variations') return false;
  return true;
}

function beginHttpRequest(request: FastifyRequest, reply: FastifyReply): HttpRequestState {
  const lifecycle = createLogicalRequestLifecycle();
  const state: HttpRequestState = { lifecycle };
  requests.set(request, state);
  if (request.raw.aborted || reply.raw.destroyed) {
    lifecycle.terminate('client_abort');
    lifecycle.release();
    return state;
  }
  if (!lifecycle.admitted) {
    endAbortedResponse(request, reply, lifecycle.signal.reason as LogicalRequestError);
    lifecycle.release();
    return state;
  }

  // 正文解析或鉴权失败时不会进入处理器。已进入时仍要等处理器与响应都结束。
  const finishResponse = () => {
    state.responseFinished = true;
    lifecycle.signal.removeEventListener('abort', onAbort);
    request.raw.off('aborted', onClientAbort);
    reply.raw.off('finish', onFinish);
    reply.raw.off('close', onClose);
    if (!state.handlerRunning) lifecycle.release();
  };
  const onAbort = () => endAbortedResponse(request, reply, lifecycle.signal.reason as LogicalRequestError);
  const onClientAbort = () => lifecycle.terminate('client_abort');
  const onFinish = () => {
    lifecycle.terminate(reply.statusCode < 400 ? 'completed' : reply.statusCode < 500 ? 'rejected' : 'upstream_error');
    finishResponse();
  };
  const onClose = () => {
    if (!reply.raw.writableFinished) onClientAbort();
    finishResponse();
  };
  lifecycle.signal.addEventListener('abort', onAbort, { once: true });
  request.raw.once('aborted', onClientAbort);
  reply.raw.once('finish', onFinish);
  reply.raw.once('close', onClose);
  return state;
}

export function beginEncodedRequest(request: FastifyRequest, reply: FastifyReply) {
  if (!config.proxyGlobalConcurrencyLimit && !config.proxyRequestTimeoutSec) return;
  const inherited = context.getStore();
  if (inherited?.active) return inherited.signal;
  return beginHttpRequest(request, reply).lifecycle.signal;
}

export function registerLogicalRequestLifecycle(app: FastifyInstance, resolveAuth?: (request: FastifyRequest) => ProxyAuthContext | null) {
  app.addHook('onRoute', (options) => {
    if (!isManagedProxySurface(options.method, options.url)) return;
    const handler = options.handler;
    options.handler = async function (request, reply) {
      const inherited = context.getStore();
      if (inherited?.active) {
        requests.set(request, { lifecycle: inherited });
        throwIfRequestTerminated();
        return inherited.runNestedHandler(() => handler.call(this, request, reply));
      }
      const state = requests.get(request) ?? beginHttpRequest(request, reply);
      const { lifecycle } = state;
      if (!lifecycle.active || lifecycle.signal.aborted) return reply;
      lifecycle.auth = resolveAuth?.(request) ?? undefined;
      state.handlerRunning = true;
      return runWithLogicalRequest(lifecycle, async () => {
        try {
          const result = await handler.call(this, request, reply);
          if (lifecycle.signal.aborted) return reply;
          return result;
        } catch (error) {
          if (lifecycle.signal.aborted) {
            endAbortedResponse(request, reply, lifecycle.signal.reason as LogicalRequestError);
            return reply;
          }
          lifecycle.terminate('upstream_error');
          throw error;
        } finally {
          state.handlerRunning = false;
          if (state.responseFinished) lifecycle.release();
        }
      });
    };
  });
}
