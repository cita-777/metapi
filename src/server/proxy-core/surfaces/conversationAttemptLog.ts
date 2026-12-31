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
} from '../../services/upstreamEndpointRuntimeMemory.js';
import type {
  BuiltEndpointRequest,
  EndpointAttemptContext,
  EndpointAttemptSuccessContext,
} from '../orchestration/endpointFlow.js';
import { responseDebugDecision, type ResponseDecision } from '../originalResponse.js';

type EndpointMemory = Omit<Parameters<typeof recordUpstreamEndpointSuccess>[0], 'requestPath' | 'endpoint'>;

export function createConversationAttemptLog(input: {
  debugTrace: ProxyDebugTraceSession | null;
  endpointCount: number;
  memory: EndpointMemory | null;
  responseDecision: (response: EndpointAttemptSuccessContext['response'], path: string) => ResponseDecision;
  requestBody?: (request: BuiltEndpointRequest) => unknown;
}) {
  const { debugTrace, memory } = input;
  const base = reserveSurfaceProxyDebugAttemptBase(debugTrace, input.endpointCount);

  async function record(ctx: EndpointAttemptSuccessContext, rawErrorText: string | null) {
    const { request, response } = ctx;
    const endpoint = { requestPath: request.path, endpoint: request.endpoint };
    // Compact 不影响后续请求的端点偏好。未开启调试时仍需记录常规端点的结果。
    const memoryWrite = memory === null ? null : rawErrorText === null
      ? recordUpstreamEndpointSuccess({ ...memory, ...endpoint })
      : recordUpstreamEndpointFailure({ ...memory, ...endpoint, status: response.status, errorText: rawErrorText });
    if (!debugTrace) return;

    const decision = input.responseDecision(response, request.path);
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
      requestBody: input.requestBody ? input.requestBody(request) : request.body,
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

  return {
    failed: (ctx: EndpointAttemptContext) => record(ctx, ctx.rawErrText),
    succeeded: (ctx: EndpointAttemptSuccessContext) => record(ctx, null),
    downgraded: (ctx: EndpointAttemptContext & { errText: string }) =>
      safeUpdateSurfaceProxyDebugAttempt(debugTrace, base + ctx.endpointIndex, {
        downgradeDecision: true,
        downgradeReason: ctx.errText,
        rawErrorText: ctx.rawErrText,
      }),
  };
}
