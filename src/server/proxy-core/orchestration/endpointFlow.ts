import type { ProxyRuntimeRequest, RuntimeResponse } from '../executors/types.js';
import { fetch } from 'undici';
import { throwIfRequestTerminated } from '../logicalRequestLifecycle.js';
import { serializeProxyRequest } from '../originalRequest.js';
import { readRuntimeResponseText } from '../executors/types.js';
import { fetchWithObservedFirstByte, isObservedFirstByteTimeoutResponse } from '../firstByteTimeout.js';
import { withSiteProxyRequestInit } from '../../services/siteProxy.js';
import {
  buildUpstreamUrl,
  summarizeUpstreamError,
  type UpstreamEndpoint,
} from './upstreamRequest.js';
import {
  isModelUnsupportedErrorMessage,
  isProtocolEndpointFailureMessage,
} from './failureVocabulary.js';

export type BuiltEndpointRequest = ProxyRuntimeRequest;

export type EndpointAttemptContext = {
  endpointIndex: number;
  endpointCount: number;
  request: BuiltEndpointRequest;
  targetUrl: string;
  response: Awaited<ReturnType<typeof fetch>>;
  rawErrText: string;
  recoverApplied?: boolean;
};

export type EndpointAttemptSuccessContext = {
  endpointIndex: number;
  endpointCount: number;
  request: BuiltEndpointRequest;
  targetUrl: string;
  response: Awaited<ReturnType<typeof fetch>>;
  recoverApplied?: boolean;
};

export type EndpointRecoverResult = {
  upstream: Awaited<ReturnType<typeof fetch>>;
  upstreamPath: string;
  request?: BuiltEndpointRequest;
  targetUrl?: string;
} | null;

export type EndpointFlowFailure = {
  ok: false;
  status: number;
  errText: string;
  rawErrText?: string;
  attemptTimedOut?: boolean;
  aggregateFailure?: RuntimeResponse['aggregateFailure'];
};

export type EndpointFlowResult =
  | {
    ok: true;
    upstream: Awaited<ReturnType<typeof fetch>>;
    upstreamPath: string;
  }
  | EndpointFlowFailure;

type EndpointDispatchOptions = {
  siteUrl: string;
  proxyUrl?: string | null;
  firstByteTimeoutMs?: number;
};

export type ExecuteEndpointFlowInput = EndpointDispatchOptions & {
  disableCrossProtocolFallback?: boolean;
  endpointCandidates: UpstreamEndpoint[];
  buildRequest: (endpoint: UpstreamEndpoint, endpointIndex: number) => BuiltEndpointRequest;
  prepareRequest?: (request: BuiltEndpointRequest) => BuiltEndpointRequest;
  dispatchRequest?: (
    request: BuiltEndpointRequest,
    targetUrl: string,
    signal?: AbortSignal,
  ) => Promise<Awaited<ReturnType<typeof fetch>>>;
  tryRecover?: (ctx: EndpointAttemptContext, sent: BuiltEndpointRequest, options: EndpointDispatchOptions) => Promise<EndpointRecoverResult>;
  shouldDowngrade?: (ctx: EndpointAttemptContext) => boolean;
  shouldAbortRemainingEndpoints?: (ctx: EndpointAttemptContext & { errText: string }) => boolean;
  onDowngrade?: (ctx: EndpointAttemptContext & { errText: string }) => void | Promise<void>;
  onAttemptFailure?: (ctx: EndpointAttemptContext & { errText: string }) => void | Promise<void>;
  onAttemptSuccess?: (ctx: EndpointAttemptSuccessContext) => void | Promise<void>;
};

type RecoveryDispatch = (request: BuiltEndpointRequest, targetUrl?: string) => Promise<RuntimeResponse>;

export function createEndpointRecovery(
  dispatch: (request: BuiltEndpointRequest, targetUrl?: string, signal?: AbortSignal) => Promise<RuntimeResponse>,
  recover: (ctx: EndpointAttemptContext, retry: RecoveryDispatch, sent: BuiltEndpointRequest) => Promise<EndpointRecoverResult>,
): NonNullable<ExecuteEndpointFlowInput['tryRecover']> {
  return async (ctx, sent, options) => {
    if (sent.requestBody !== 'original' && sent.requestBody !== 'model') return recover(ctx, dispatch, sent);

    // 原文占用了首发，第一份处理后的请求仍应享有完整的首字节时限。
    let first = true;
    const timeout = Symbol('recovery-timeout');
    const retry: RecoveryDispatch = async (request, targetUrl) => {
      if (!first) return dispatch(request, targetUrl);
      first = false;
      const url = targetUrl ?? buildUpstreamUrl(options.proxyUrl || options.siteUrl, request.path);
      const response = await fetchWithObservedFirstByte(
        (signal) => dispatch(request, url, signal),
        { firstByteTimeoutMs: options.firstByteTimeoutMs },
      );
      if (!isObservedFirstByteTimeoutResponse(response)) return response;

      // 退出整个兼容候选循环，保留超时响应及本次实际发送的请求供端点流程收尾。
      ctx.request = request;
      ctx.targetUrl = url;
      ctx.response = response;
      ctx.rawErrText = await readRuntimeResponseText(response);
      throw timeout;
    };
    try {
      return await recover(ctx, retry, sent);
    } catch (error) {
      if (error !== timeout) throw error;
      return null;
    }
  };
}

export function withUpstreamPath(path: string, message: string): string {
  return `[upstream:${path}] ${message}`;
}

// 仅识别路径/端点不存在或未实现类错误；鉴权、限流与模型不存在保持原有语义。
export function isEndpointNotFoundFailure(status: number, upstreamErrorText?: string | null): boolean {
  if (status === 401 || status === 403 || status === 429) return false;
  if (isModelUnsupportedErrorMessage(upstreamErrorText)) return false;
  if (status === 404 || status === 405 || status === 501) return true;
  if (status === 400 && isProtocolEndpointFailureMessage(upstreamErrorText)) return true;
  return false;
}

export function selectEndpointFlowFailure(
  previous: EndpointFlowFailure | null,
  current: EndpointFlowFailure,
): EndpointFlowFailure {
  if (
    previous
    && !isEndpointNotFoundFailure(previous.status, previous.rawErrText ?? previous.errText)
    && isEndpointNotFoundFailure(current.status, current.rawErrText ?? current.errText)
  ) {
    return previous;
  }
  return current;
}

async function runEndpointFlowHook<T>(
  hook: ((ctx: T) => void | Promise<void>) | undefined,
  ctx: T,
  hookName: string,
): Promise<void> {
  if (!hook) return;
  try {
    await hook(ctx);
  } catch (error) {
    console.error(`endpointFlow ${hookName} hook failed`, error);
  }
}

export async function executeEndpointFlow(input: ExecuteEndpointFlowInput): Promise<EndpointFlowResult> {
  const endpointCount = input.endpointCandidates.length;
  let selectedFailure: EndpointFlowFailure | null = null;
  for (let endpointIndex = 0; endpointIndex < endpointCount; endpointIndex += 1) {
    throwIfRequestTerminated();
    const endpoint = input.endpointCandidates[endpointIndex];
    const normal = input.buildRequest(endpoint, endpointIndex);
    const request = input.prepareRequest?.(normal) ?? normal;
    const defaultTarget = buildUpstreamUrl(input.siteUrl, request.path);
    const targetUrl = input.proxyUrl
      ? buildUpstreamUrl(input.proxyUrl, request.path)
      : defaultTarget;

    const attemptStartedAtMs = Date.now();
    let response: RuntimeResponse = await fetchWithObservedFirstByte(
      async (signal) => (
        input.dispatchRequest
          ? await input.dispatchRequest(request, targetUrl, signal)
          : await fetch(targetUrl, await withSiteProxyRequestInit(input.siteUrl, {
            method: 'POST',
            headers: request.headers,
            body: serializeProxyRequest(request),
            signal,
          }))
      ),
      {
        firstByteTimeoutMs: input.firstByteTimeoutMs,
        startedAtMs: attemptStartedAtMs,
      },
    );

    if (response.ok) {
      await runEndpointFlowHook(input.onAttemptSuccess, {
        endpointIndex,
        endpointCount,
        request,
        targetUrl,
        response,
        recoverApplied: false,
      }, 'onAttemptSuccess');
      return {
        ok: true,
        upstream: response,
        upstreamPath: request.path,
      };
    }

    let rawErrText = await readRuntimeResponseText(response).catch(() => 'unknown error');
    throwIfRequestTerminated();
    const baseContext: EndpointAttemptContext = {
      endpointIndex,
      endpointCount,
      request,
      targetUrl,
      response,
      rawErrText,
      recoverApplied: false,
    };
    const isLastEndpoint = endpointIndex >= endpointCount - 1;

    if (input.tryRecover && !isObservedFirstByteTimeoutResponse(response)) {
      // 兼容重试始终从经过转换和策略处理的版本构造。没有重发时仍记录本次实际请求。
      const recovery = request === normal ? baseContext : {
        ...baseContext, request: normal, targetUrl: buildUpstreamUrl(input.proxyUrl || input.siteUrl, normal.path),
      };
      const recovered = await input.tryRecover(recovery, request, input);
      if (recovery !== baseContext && (recovered || recovery.response !== response || recovery.request !== normal)) {
        Object.assign(baseContext, recovery);
      }
      baseContext.recoverApplied = recovered !== null
        || baseContext.request !== request
        || baseContext.response !== response
        || baseContext.rawErrText !== rawErrText;
      if (recovered?.upstream.ok) {
        const recoveredRequest = recovered.request ?? baseContext.request;
        const recoveredTargetUrl = recovered.targetUrl ?? (
          input.proxyUrl
            ? buildUpstreamUrl(input.proxyUrl, recovered.upstreamPath)
            : buildUpstreamUrl(input.siteUrl, recovered.upstreamPath)
        );
        await runEndpointFlowHook(input.onAttemptSuccess, {
          endpointIndex,
          endpointCount,
          request: recoveredRequest,
          targetUrl: recoveredTargetUrl,
          response: recovered.upstream,
          recoverApplied: true,
        }, 'onAttemptSuccess');
        return {
          ok: true,
          upstream: recovered.upstream,
          upstreamPath: recovered.upstreamPath,
        };
      }
    }

    rawErrText = baseContext.rawErrText;
    response = baseContext.response;
    const attemptTimedOut = isObservedFirstByteTimeoutResponse(response);
    if (attemptTimedOut && !isLastEndpoint) {
      const errText = rawErrText.trim() || 'first byte timeout';
      await runEndpointFlowHook(input.onAttemptFailure, { ...baseContext, errText }, 'onAttemptFailure');
      selectedFailure = selectEndpointFlowFailure(selectedFailure, {
        ok: false,
        status: response.status,
        errText,
        rawErrText,
        attemptTimedOut: true,
      });
      if (input.disableCrossProtocolFallback) return selectedFailure;
      continue;
    }
    const summary = summarizeUpstreamError(response.status, rawErrText);
    const errText = response.aggregateFailure && !attemptTimedOut
      ? summary
      : withUpstreamPath(baseContext.request.path, summary);
    await runEndpointFlowHook(input.onAttemptFailure, {
      ...baseContext,
      errText,
    }, 'onAttemptFailure');

    const failure: EndpointFlowFailure = {
      ok: false as const,
      status: response.status || 502,
      errText,
      rawErrText,
      ...(response.aggregateFailure && { aggregateFailure: response.aggregateFailure }),
      ...(attemptTimedOut ? { attemptTimedOut: true } : {}),
    };
    selectedFailure = selectEndpointFlowFailure(selectedFailure, failure);
    if (isLastEndpoint || input.disableCrossProtocolFallback) return selectedFailure;
    if (input.shouldAbortRemainingEndpoints?.({ ...baseContext, errText })) return selectedFailure;
    if (!input.shouldDowngrade?.(baseContext)) return selectedFailure;
    await runEndpointFlowHook(input.onDowngrade, { ...baseContext, errText }, 'onDowngrade');
  }

  return selectedFailure ?? { ok: false, status: 502, errText: 'Upstream request failed' };
}
