import { config } from '../../config.js';
import {
  buildSurfaceProxyDebugResponseHeaders,
  captureSurfaceProxyDebugSuccessResponseBody,
  parseSurfaceProxyDebugTextPayload,
  reserveSurfaceProxyDebugAttemptBase,
  safeInsertSurfaceProxyDebugAttempt,
  safeUpdateSurfaceProxyDebugAttempt,
} from '../../services/proxyDebugTraceRuntime.js';
import type { ProxyDebugTraceSession } from '../../services/proxyDebugTraceStore.js';
import {
  recordUpstreamEndpointFailure,
  recordUpstreamEndpointSuccess,
  type EndpointRuntimeContext,
} from '../../services/upstreamEndpointRuntimeMemory.js';
import { shouldAbortSameSiteEndpointFallback } from '../../services/proxyRetryPolicy.js';
import type { SelectedChannel } from '../../services/tokenRouter.js';
import { promoteRequiredEndpointCandidateAfterProtocolError } from '../../transformers/shared/endpointCompatibility.js';
import {
  executeEndpointFlow,
  type BuiltEndpointRequest,
  type EndpointAttemptSuccessContext,
  type ExecuteEndpointFlowInput,
} from '../orchestration/endpointFlow.js';
import { responseDebugDecision, type ResponseDecision } from '../originalResponse.js';
import { getExpectedChatChoices, type createSurfaceFailureToolkit } from './sharedSurface.js';

type ConversationEndpoints = Pick<ExecuteEndpointFlowInput,
  'siteUrl' | 'endpointCandidates' | 'buildRequest' | 'prepareRequest' | 'dispatchRequest' |
  'tryRecover' | 'shouldDowngrade' | 'disableCrossProtocolFallback' | 'firstByteTimeoutMs'
> & {
  debugTrace: ProxyDebugTraceSession | null;
  memory: EndpointRuntimeContext | null;
  responseDecision: (response: EndpointAttemptSuccessContext['response'], path: string) => ResponseDecision;
  requestBody?: (request: BuiltEndpointRequest) => unknown;
  // Gemini 兼容请求只更新调试记录，端点顺序和失败结算由 Gemini 入口处理。
  downgrade: {
    selected: SelectedChannel;
    requestedModel: string;
    retryCount: number;
    startTime: number;
    log: ReturnType<typeof createSurfaceFailureToolkit>['log'];
  } | null;
};

export async function executeConversationEndpoints(input: ConversationEndpoints) {
  const { debugTrace, memory, responseDecision, requestBody, downgrade, ...flow } = input;
  const base = reserveSurfaceProxyDebugAttemptBase(debugTrace, flow.endpointCandidates.length);
  let expectedChoices = 1;

  async function record(ctx: EndpointAttemptSuccessContext, rawErrorText: string | null) {
    const { request, response } = ctx;
    const endpoint = { requestPath: request.path, endpoint: request.endpoint };
    // Compact 不影响后续请求的端点偏好。未开启调试时仍需记录常规端点的结果。
    const memoryWrite = memory === null ? null : rawErrorText === null
      ? recordUpstreamEndpointSuccess({ ...memory, ...endpoint })
      : recordUpstreamEndpointFailure({ ...memory, ...endpoint, status: response.status, errorText: rawErrorText });
    if (!debugTrace) return;

    const decision = responseDecision(response, request.path);
    const responseBody = rawErrorText !== null
      ? parseSurfaceProxyDebugTextPayload(rawErrorText)
      : decision.mode === 'original' ? null : await captureSurfaceProxyDebugSuccessResponseBody(debugTrace, ctx);
    await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
      ...endpoint,
      attemptIndex: base + ctx.endpointIndex,
      targetUrl: ctx.targetUrl,
      runtimeExecutor: request.runtime?.executor || 'default',
      requestHeaders: request.headers,
      // 恢复会话时调用方会隐藏历史正文，必须保留显式的 null。
      requestBody: requestBody ? requestBody(request) : request.body,
      responseStatus: response.status,
      responseHeaders: buildSurfaceProxyDebugResponseHeaders(response),
      responseBody,
      rawErrorText,
      recoverApplied: ctx.recoverApplied === true,
      downgradeDecision: false,
      downgradeReason: null,
      memoryWrite: responseDebugDecision(decision, memoryWrite),
    });
  }

  const result = await executeEndpointFlow({
    ...flow,
    disableCrossProtocolFallback: flow.disableCrossProtocolFallback || config.disableCrossProtocolFallback,
    firstByteTimeoutMs: flow.firstByteTimeoutMs ?? Math.max(0, Math.trunc(config.proxyFirstByteTimeoutSec * 1000)),
    shouldAbortRemainingEndpoints: (ctx) =>
      shouldAbortSameSiteEndpointFallback(ctx.response.status, ctx.rawErrText || ctx.errText),
    onAttemptFailure: (ctx) => record(ctx, ctx.rawErrText),
    onAttemptSuccess(ctx) {
      expectedChoices = getExpectedChatChoices(ctx.request);
      return record(ctx, null);
    },
    async onDowngrade(ctx) {
      if (downgrade) {
        promoteRequiredEndpointCandidateAfterProtocolError(flow.endpointCandidates, {
          currentEndpoint: ctx.request.endpoint,
          upstreamErrorText: ctx.rawErrText,
        });
      }
      await safeUpdateSurfaceProxyDebugAttempt(debugTrace, base + ctx.endpointIndex, {
        downgradeDecision: true,
        downgradeReason: ctx.errText,
        rawErrorText: ctx.rawErrText,
      });
      if (downgrade) {
        await downgrade.log({
          selected: downgrade.selected,
          modelRequested: downgrade.requestedModel,
          status: 'failed',
          httpStatus: ctx.response.status,
          latencyMs: Date.now() - downgrade.startTime,
          errorMessage: ctx.errText,
          retryCount: downgrade.retryCount,
        });
      }
    },
  });
  return result.ok ? { ...result, expectedChoices } : result;
}
