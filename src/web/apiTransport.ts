import { isObject } from './valueHelpers.js';
import { httpStatusErrorMessage, NETWORK_ERROR_MESSAGE } from './domain/errorMessage.js';
import {
  clearAuthSessionIfCurrent,
  getAuthSession,
  isCurrentAuthSession,
  subscribeAuthSession,
} from './authSession.js';

/** api.ts 的内部传输实现；业务页面只通过 api.ts 使用领域方法。 */
export type ApiRequestOptions = Pick<RequestInit, 'signal'> & {
  /** 0 关闭请求业务超时，仍受管理会话到期和调用方取消约束。 */
  timeoutMs?: number;
};
export type RequestOptions = RequestInit & ApiRequestOptions;

export class ApiError extends Error {
  readonly status: number;
  readonly payload: unknown;

  constructor(status: number, message: string, payload?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.payload = payload;
  }

  // tRPC 对单项操作的拒绝不影响已验证的管理会话。
  get rejectsSession(): boolean {
    if (this.status !== 403) return this.status === 401;
    const body = this.payload;
    return !(isObject(body) && isObject(body.error)
      && isObject(body.error.data) && body.error.data.code === 'FORBIDDEN');
  }
}

export async function responseError(response: Response): Promise<ApiError> {
  const text = await response.text();
  let payload: unknown = text;
  try {
    payload = JSON.parse(text);
  } catch {
    /* 非 JSON 错误保留原文。 */
  }
  const data = isObject(payload) ? payload : null;
  const nested = isObject(data?.error) ? data.error : null;
  const rawDetail =
    typeof data?.message === 'string'
      ? data.message
      : typeof data?.error === 'string'
        ? data.error
        : typeof nested?.message === 'string'
          ? nested.message
          : null;
  const detail = rawDetail?.trim() || null;
  return new ApiError(
    response.status,
    detail || httpStatusErrorMessage(response.status),
    payload,
  );
}

function abortError(): DOMException {
  return new DOMException('请求已取消', 'AbortError');
}

type ResponseContext = {
  response: Response;
  run: <T>(operation: () => Promise<T>) => Promise<T>;
  cleanup: () => void;
  stopTimeout: () => void;
  signal: AbortSignal;
  onAbort: Set<() => void>;
};

/** 所有 fetch、正文读取和 stream 都绑定启动时的认证代次。 */
async function openResponse(
  url: string,
  options: RequestOptions,
  candidateToken?: string,
): Promise<ResponseContext> {
  const session = getAuthSession();
  const token = candidateToken ?? session.token;
  if (!token) throw new ApiError(401, '登录已失效，请重新登录');
  const {
    timeoutMs = 30_000,
    signal: externalSignal,
    ...fetchOptions
  } = options;
  const controller = new AbortController();
  const signal = controller.signal;
  const listeners: Array<() => void> = [];
  const onAbort = new Set<() => void>();
  let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
  let expiryHandle: ReturnType<typeof setTimeout> | undefined;
  let closed = false;

  const stopTimeout = () => {
    if (timeoutHandle !== undefined) clearTimeout(timeoutHandle);
    timeoutHandle = undefined;
  };
  const cleanup = () => {
    if (closed) return;
    closed = true;
    stopTimeout();
    if (expiryHandle !== undefined) clearTimeout(expiryHandle);
    for (const remove of listeners) remove();
    onAbort.clear();
  };
  const abort = (reason: Error) => controller.abort(reason);
  const abortPromise = new Promise<never>((_resolve, reject) => {
    const handler = () => {
      reject(signal.reason);
      for (const callback of [...onAbort]) callback();
    };
    signal.addEventListener('abort', handler, { once: true });
    listeners.push(() => signal.removeEventListener('abort', handler));
  });
  // 在 fetch 忽略 signal 或尚未开始消费正文时也不能留下未处理 rejection。
  void abortPromise.catch(() => {});
  for (const parent of [externalSignal, session.signal]) {
    if (!parent) continue;
    if (parent.aborted) {
      abort(abortError());
      continue;
    }
    const handler = () => abort(abortError());
    parent.addEventListener('abort', handler, { once: true });
    listeners.push(() => parent.removeEventListener('abort', handler));
  }
  // 原始 Response 可比页面活得更久，跨 tab 通知不能依赖 React 订阅者。
  listeners.push(subscribeAuthSession(() => abort(abortError())));
  if (session.expiresAt !== null) {
    expiryHandle = setTimeout(
      () => {
        if (!isCurrentAuthSession(session)) abort(abortError());
      },
      Math.max(0, session.expiresAt - Date.now()),
    );
  }
  if (timeoutMs !== 0) {
    timeoutHandle = setTimeout(() => {
      const error = new Error(
        `请求超时（${Math.max(1, Math.round(timeoutMs / 1000))}s）`,
      );
      error.name = 'TimeoutError';
      abort(error);
    }, timeoutMs);
  }
  const assertCurrent = () => {
    if (signal.aborted) throw signal.reason;
    if (!isCurrentAuthSession(session)) throw abortError();
  };
  const run = async <T>(operation: () => Promise<T>): Promise<T> => {
    assertCurrent();
    const result = await Promise.race([operation(), abortPromise]);
    assertCurrent();
    return result;
  };

  let receivedResponse: Response | undefined;
  try {
    assertCurrent();
    const headers = new Headers(fetchOptions.headers);
    headers.set('Authorization', `Bearer ${token}`);
    if (fetchOptions.body && !headers.has('Content-Type'))
      headers.set('Content-Type', 'application/json');
    const response = await run(
      // 307/308 会让浏览器重发正文。管理请求可能含凭据，也可能已经启动了上游操作。
      () => fetch(url, { ...fetchOptions, headers, signal, redirect: 'error' }).then(
        (result) => {
          receivedResponse = result;
          if (signal.aborted) void result.body?.cancel().catch(() => {});
          return result;
        },
        (cause) => {
          if (signal.aborted) throw signal.reason;
          if (cause instanceof TypeError) {
            throw new Error(NETWORK_ERROR_MESSAGE, { cause });
          }
          throw cause;
        },
      ),
    );
    const context = { response, run, cleanup, stopTimeout, signal, onAbort };
    if (response.status === 401 || response.status === 403) {
      const error = await run(() => responseError(bindResponseBody(context))).catch((cause: unknown) => {
        // 正文中断不改变已经收到的认证拒绝，取消和身份切换仍由调用方处理。
        if (externalSignal?.aborted || !isCurrentAuthSession(session)) throw cause;
        return new ApiError(response.status, httpStatusErrorMessage(response.status));
      });
      if (candidateToken === undefined && error.rejectsSession) clearAuthSessionIfCurrent(session);
      throw error;
    }
    return context;
  } catch (error) {
    // headers 已收到但 body 尚未移交时，取消也必须释放上游。
    if (receivedResponse && !receivedResponse.bodyUsed)
      void receivedResponse.body?.cancel().catch(() => {});
    cleanup();
    throw error;
  }
}

export async function withApiResponse<T>(
  url: string,
  options: RequestOptions,
  consume: (response: Response) => Promise<T>,
  candidateToken?: string,
): Promise<T> {
  const context = await openResponse(url, options, candidateToken);
  // 浏览器可能为 204 提供空流，但 Response 构造器不接受带流的 204。直接在 run 内消费，仍受会话和超时保护。
  const response = context.response.status === 204 ? context.response : bindResponseBody(context);
  try {
    return await context.run(() => consume(response));
  } finally {
    if (!response.bodyUsed) void response.body?.cancel().catch(() => {});
    context.cleanup();
  }
}

/** 流式响应只限制响应头等待；会话/调用方取消一直保留到 body 结束。 */
export async function fetchApiResponse(
  url: string,
  options: RequestOptions,
): Promise<Response> {
  const context = await openResponse(url, options);
  if (context.response.ok) context.stopTimeout();
  return bindResponseBody(context);
}

function bindResponseBody(context: ResponseContext): Response {
  const response = context.response;
  if (!response.body) {
    context.cleanup();
    return response;
  }
  const reader = response.body.getReader();
  let finished = false;
  const release = (reason?: unknown) => {
    if (finished) return;
    finished = true;
    context.cleanup();
    // 不等待可能永不 settle 的上游 cancel；浏览器消费者必须立即结束。
    void reader.cancel(reason).catch(() => {});
    reader.releaseLock();
  };
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      context.onAbort.add(() => {
        if (finished) return;
        controller.error(context.signal.reason);
        void release(context.signal.reason);
      });
    },
    async pull(controller) {
      try {
        const { done, value } = await context.run(() => reader.read());
        if (finished) return;
        if (done) {
          finished = true;
          controller.close();
          reader.releaseLock();
          context.cleanup();
          return;
        }
        controller.enqueue(value);
      } catch (error) {
        const failure =
          !context.signal.aborted && error instanceof TypeError
            ? new Error(NETWORK_ERROR_MESSAGE, { cause: error })
            : error;
        if (!finished) {
          controller.error(failure);
          release(failure);
        }
      }
    },
    cancel: release,
  });
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}
