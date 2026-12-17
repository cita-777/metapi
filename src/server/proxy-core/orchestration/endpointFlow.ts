import { fetch } from 'undici';
import { applyRequestOverrideRules } from '../../services/requestOverride.js';
import {
  learnUpstreamRequestBodyEncoding,
  maybeCompressUpstreamRequestBody,
  resolveRequestOrigin,
} from '../../services/requestBodyCompression.js';
import { readRuntimeResponseText, type ReadRuntimeResponseTextOptions } from '../executors/types.js';
import { fetchWithObservedFirstByte, isObservedFirstByteTimeoutResponse } from '../firstByteTimeout.js';
import { withSiteProxyRequestInit } from '../../services/siteProxy.js';
import { parseUpstreamRetryHint } from '../../services/upstreamRetryAfter.js';
import { mergeParamOverrideIntoBody } from '../../services/siteParamOverride.js';
import { isNoneReasoningEffortRejection, isReasoningEffortOffLadder, readReasoningEffortFromBody, stripReasoningEffortFromBody, stripThinkingModeFromBody } from '../../services/reasoningEffort.js';
import { isThinkingModePassbackError } from '../../transformers/shared/endpointCompatibility.js';
import {
  buildUpstreamUrl,
  summarizeUpstreamError,
  type UpstreamEndpoint,
} from './upstreamRequest.js';

export type BuiltEndpointRequest = {
  endpoint: UpstreamEndpoint;
  path: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
  runtime?: {
    executor: 'default' | 'codex' | 'gemini-native' | 'gemini-cli' | 'antigravity' | 'claude';
    modelName?: string;
    stream?: boolean;
    oauthProjectId?: string | null;
    action?: 'generateContent' | 'streamGenerateContent' | 'countTokens';
  };
};

export type EndpointAttemptContext = {
  endpointIndex: number;
  endpointCount: number;
  request: BuiltEndpointRequest;
  targetUrl: string;
  response: Awaited<ReturnType<typeof fetch>>;
  rawErrText: string;
  recoverApplied?: boolean;
  dispatchRecoveryRequest: (
    request: BuiltEndpointRequest,
    targetUrl?: string,
  ) => Promise<Awaited<ReturnType<typeof fetch>>>;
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

export type EndpointFlowResult =
  | {
    ok: true;
    upstream: Awaited<ReturnType<typeof fetch>>;
    upstreamPath: string;
  }
  | {
    ok: false;
    status: number;
    errText: string;
    rawErrText?: string;
    /** Reset hint (Retry-After / *-ratelimit-*-reset) of the failing response. */
    retryAfterMs?: number | null;
  };

export type ExecuteEndpointFlowInput = {
  siteUrl: string;
  proxyUrl?: string | null;
  /** Route-channel declarative body operations applied before legacy site override. */
  requestOverrideRules?: unknown;
  paramOverride?: string | null;
  disableCrossProtocolFallback?: boolean;
  endpointCandidates: UpstreamEndpoint[];
  buildRequest: (endpoint: UpstreamEndpoint, endpointIndex: number) => BuiltEndpointRequest;
  dispatchRequest?: (
    request: BuiltEndpointRequest,
    targetUrl: string,
    signal?: AbortSignal,
  ) => Promise<Awaited<ReturnType<typeof fetch>>>;
  firstByteTimeoutMs?: number;
  /** Guard every failure-body read and stop fallback when the caller is gone. */
  bodyReadOptions?: ReadRuntimeResponseTextOptions;
  tryRecover?: (ctx: EndpointAttemptContext) => Promise<EndpointRecoverResult>;
  shouldDowngrade?: (ctx: EndpointAttemptContext) => boolean;
  shouldAbortRemainingEndpoints?: (ctx: EndpointAttemptContext & { errText: string }) => boolean;
  /** Same-endpoint redispach after an effort rejection (body already downgraded by onAttemptFailure). */
  shouldRetryInPlace?: (ctx: EndpointAttemptContext & { errText: string }) => boolean;
  /**
   * Clamp the FINAL outbound body (after paramOverride/requestOverrideRules)
   * to the site's learned effort ceiling. Overrides merge AFTER the surface's
   * build-time clamp, so without this hook a configured override could
   * resurrect a value the relay already rejected — including on the in-place
   * retry, which would burn the only bounded redispach on the same 400.
   */
  enforceEffortCeiling?: (body: Record<string, unknown>, endpoint: UpstreamEndpoint) => void;
  /**
   * Privacy masking: the last transformation before dispatch. Returns the body
   * as it may go to the vendor, and throws RedactionBlockedError for a value of
   * a kind the user set to block — the request is then held back, never sent
   * as written, and the surface answers 503.
   */
  maskRequestBody?: (body: Record<string, unknown>, endpoint: UpstreamEndpoint) => Record<string, unknown>;
  onDowngrade?: (ctx: EndpointAttemptContext & { errText: string }) => void | Promise<void>;
  onAttemptFailure?: (ctx: EndpointAttemptContext & { errText: string }) => void | Promise<void>;
  onAttemptSuccess?: (ctx: EndpointAttemptSuccessContext) => void | Promise<void>;
};

export function withUpstreamPath(path: string, message: string): string {
  return `[upstream:${path}] ${message}`;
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
  input.bodyReadOptions?.signal?.throwIfAborted();
  if (endpointCount <= 0) {
    return {
      ok: false,
      status: 502,
      errText: 'Upstream request failed',
    };
  }

  let finalStatus = 0;
  let finalErrText = 'unknown error';
  let finalRawErrText: string | undefined;
  // The last failing response's reset hint: parsed once here because the response
  // headers are gone by the time the failure reaches the retry decision.
  let finalRetryAfterMs: number | null = null;
  const readFailureBody = (response: Awaited<ReturnType<typeof fetch>>) => (
    readRuntimeResponseText(response, input.bodyReadOptions).catch((error) => {
      // An idle upstream error body may still fall back; a disconnected caller
      // must not silently turn into "unknown error" and dispatch another hop.
      if (input.bodyReadOptions?.signal?.aborted) throw error;
      return 'unknown error';
    })
  );

  for (let endpointIndex = 0; endpointIndex < endpointCount; endpointIndex += 1) {
    input.bodyReadOptions?.signal?.throwIfAborted();
    finalRetryAfterMs = null;
    const endpoint = input.endpointCandidates[endpointIndex] as UpstreamEndpoint;
    const request = input.buildRequest(endpoint, endpointIndex);
    if (input.requestOverrideRules) {
      request.body = applyRequestOverrideRules(request.body, input.requestOverrideRules);
    }
    if (input.paramOverride) {
      request.body = mergeParamOverrideIntoBody(request.body, input.paramOverride);
    }
    // Last gate before dispatch: clamp the FINAL body (overrides included) to
    // the site's learned effort ceiling.
    input.enforceEffortCeiling?.(request.body, endpoint);
    if (input.maskRequestBody) {
      request.body = input.maskRequestBody(request.body, endpoint);
    }
    const defaultTarget = buildUpstreamUrl(input.siteUrl, request.path);
    // proxyUrl doubles as an upstream-base override ONLY on the default fetch
    // path (no dispatch hook). Flows that supply dispatchRequest already apply
    // the outbound proxy inside the hook; rewriting the target there would send
    // the request to the proxy address itself (an HTTP proxy port answers 400).
    const targetUrl = input.proxyUrl && !input.dispatchRequest
      ? buildUpstreamUrl(input.proxyUrl, request.path)
      : defaultTarget;

    const attemptStartedAtMs = Date.now();
    const dispatchWithRemainingFirstByteBudget = (
      requestToDispatch: BuiltEndpointRequest,
      targetUrlToDispatch = targetUrl,
    ) => {
      input.bodyReadOptions?.signal?.throwIfAborted();
      const configuredTimeoutMs = Math.max(0, Math.trunc(input.firstByteTimeoutMs ?? 0));
      const elapsedMs = Math.max(0, Date.now() - attemptStartedAtMs);
      const remainingTimeoutMs = configuredTimeoutMs > 0
        ? Math.max(1, configuredTimeoutMs - elapsedMs)
        : 0;
      return fetchWithObservedFirstByte(
        async (signal) => {
          if (input.dispatchRequest) {
            return await input.dispatchRequest(requestToDispatch, targetUrlToDispatch, signal);
          }
          // Cascade hops re-upload the whole prompt through a tunnel; when the
          // upstream is a metapi instance that advertised support, send it
          // gzipped. Unknown/unpatched origins keep receiving plain JSON.
          const origin = resolveRequestOrigin(targetUrlToDispatch);
          const encoded = await maybeCompressUpstreamRequestBody({
            origin,
            headers: requestToDispatch.headers,
            bodyText: JSON.stringify(requestToDispatch.body),
          });
          const dispatched = await fetch(targetUrlToDispatch, await withSiteProxyRequestInit(targetUrlToDispatch, {
            method: 'POST',
            headers: encoded.headers,
            body: encoded.body,
            signal,
          }));
          learnUpstreamRequestBodyEncoding(origin, dispatched);
          return dispatched;
        },
        {
          firstByteTimeoutMs: remainingTimeoutMs,
          startedAtMs: attemptStartedAtMs,
        },
      );
    };
    let response = await dispatchWithRemainingFirstByteBudget(request, targetUrl);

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

    let rawErrText = await readFailureBody(response);
    const baseContext: EndpointAttemptContext = {
      endpointIndex,
      endpointCount,
      request,
      targetUrl,
      response,
      rawErrText,
      recoverApplied: false,
      dispatchRecoveryRequest: dispatchWithRemainingFirstByteBudget,
    };
    const isLastEndpoint = endpointIndex >= endpointCount - 1;

    if (isObservedFirstByteTimeoutResponse(response)) {
      const errText = rawErrText.trim() || 'first byte timeout';
      const timeoutContext = {
        ...baseContext,
        errText,
      };
      await runEndpointFlowHook(input.onAttemptFailure, timeoutContext, 'onAttemptFailure');
      finalStatus = response.status || 408;
      finalErrText = errText;
      finalRawErrText = rawErrText;
      finalRetryAfterMs = parseUpstreamRetryHint(response.headers).retryAfterMs;
      // Timeouts are site/origin latency. Surfaces pass shouldAbortRemainingEndpoints
      // from the shared taxonomy so production aborts cascade; callers without a
      // hook keep legacy fall-through for protocol recovery experiments/tests.
      if (input.disableCrossProtocolFallback) {
        break;
      }
      if (input.shouldAbortRemainingEndpoints?.({
        ...baseContext,
        errText,
      })) {
        break;
      }
      continue;
    }

    if (input.tryRecover) {
      const recovered = await input.tryRecover(baseContext);
      baseContext.recoverApplied = recovered !== null
        || baseContext.request !== request
        || baseContext.response !== response
        || baseContext.rawErrText !== rawErrText;
      if (recovered?.upstream?.ok) {
        const recoveredRequest = recovered.request ?? baseContext.request;
        const recoveredTargetUrl = recovered.targetUrl ?? (
          input.proxyUrl && !input.dispatchRequest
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
      if (recovered?.upstream) {
        baseContext.request = recovered.request ?? baseContext.request;
        baseContext.targetUrl = recovered.targetUrl ?? baseContext.targetUrl;
        baseContext.response = recovered.upstream;
        baseContext.rawErrText = await readFailureBody(recovered.upstream);
      }
    }

    input.bodyReadOptions?.signal?.throwIfAborted();
    rawErrText = baseContext.rawErrText;
    response = baseContext.response;
    finalRetryAfterMs = parseUpstreamRetryHint(response.headers).retryAfterMs;
    let errText = withUpstreamPath(
      baseContext.request.path,
      isObservedFirstByteTimeoutResponse(response)
        ? rawErrText.trim() || 'first byte timeout'
        : summarizeUpstreamError(response.status, rawErrText),
    );
    await runEndpointFlowHook(input.onAttemptFailure, {
      ...baseContext,
      errText,
    }, 'onAttemptFailure');

    // In-flow effort retry: a 400 that names the effort is a request-shape
    // verdict from THIS relay — the channel answered instantly and is healthy.
    // When the surface hook downgraded the body during onAttemptFailure
    // (mutating the shared body object buildRequest reads), redispach the SAME
    // endpoint on the SAME channel immediately instead of cascading to the
    // next endpoint with a value the relay may refuse again. Bounded by the
    // ladder: once the body sits at the floor the hook leaves it, and the
    // retryRejection gate below only fires on a NEW ladder rejection.
    if (
      response.status === 400
      && input.shouldRetryInPlace?.({
        ...baseContext,
        errText,
      }) === true
    ) {
      const retryRequest = input.buildRequest(endpoint, endpointIndex);
      if (input.requestOverrideRules) {
        retryRequest.body = applyRequestOverrideRules(retryRequest.body, input.requestOverrideRules);
      }
      if (input.paramOverride) {
        retryRequest.body = mergeParamOverrideIntoBody(retryRequest.body, input.paramOverride);
      }
      // Same final-body clamp on the in-place retry: an override would
      // otherwise resurrect the exact value the relay just rejected.
      input.enforceEffortCeiling?.(retryRequest.body, endpoint);
      // Apply after overrides so the rejected value cannot be restored on retry.
      if (
        isNoneReasoningEffortRejection(rawErrText)
        || isReasoningEffortOffLadder(readReasoningEffortFromBody(retryRequest.body))
      ) stripReasoningEffortFromBody(retryRequest.body);
      if (isThinkingModePassbackError(rawErrText)) stripThinkingModeFromBody(retryRequest.body);
      const retryTargetUrl = input.proxyUrl && !input.dispatchRequest
        ? buildUpstreamUrl(input.proxyUrl, retryRequest.path)
        : buildUpstreamUrl(input.siteUrl, retryRequest.path);
      const retryResponse = await dispatchWithRemainingFirstByteBudget(retryRequest, retryTargetUrl);
      if (retryResponse.ok) {
        await runEndpointFlowHook(input.onAttemptSuccess, {
          endpointIndex,
          endpointCount,
          request: retryRequest,
          targetUrl: retryTargetUrl,
          response: retryResponse,
          recoverApplied: false,
        }, 'onAttemptSuccess');
        return {
          ok: true,
          upstream: retryResponse,
          upstreamPath: retryRequest.path,
        };
      }
      // Still rejected: keep the loop's failure bookkeeping on the retry
      // response and let the normal cascade decide (next endpoint / channel).
      rawErrText = await readFailureBody(retryResponse);
      baseContext.request = retryRequest;
      baseContext.targetUrl = retryTargetUrl;
      baseContext.response = retryResponse;
      baseContext.rawErrText = rawErrText;
      response = retryResponse;
      // The retry answered differently from the first attempt: recompute the
      // summary so the cascade classifies (and logs) the response it is
      // actually looking at, not the first attempt's 400.
      errText = withUpstreamPath(
        baseContext.request.path,
        isObservedFirstByteTimeoutResponse(response)
          ? rawErrText.trim() || 'first byte timeout'
          : summarizeUpstreamError(response.status, rawErrText),
      );
    }

    if (input.disableCrossProtocolFallback && !isLastEndpoint) {
      finalStatus = response.status;
      finalErrText = errText;
      finalRawErrText = rawErrText;
      finalRetryAfterMs = parseUpstreamRetryHint(response.headers).retryAfterMs;
      break;
    }
    const shouldAbortRemainingEndpoints = !isLastEndpoint && !!input.shouldAbortRemainingEndpoints?.({
      ...baseContext,
      errText,
    });
    if (shouldAbortRemainingEndpoints) {
      finalStatus = response.status;
      finalErrText = errText;
      finalRawErrText = rawErrText;
      finalRetryAfterMs = parseUpstreamRetryHint(response.headers).retryAfterMs;
      break;
    }
    const shouldDowngrade = !isLastEndpoint && !!input.shouldDowngrade?.(baseContext);
    if (shouldDowngrade) {
      await runEndpointFlowHook(input.onDowngrade, {
        ...baseContext,
        errText,
      }, 'onDowngrade');
      continue;
    }

    finalStatus = response.status;
    finalErrText = errText;
    finalRawErrText = rawErrText;
    finalRetryAfterMs = parseUpstreamRetryHint(response.headers).retryAfterMs;
    break;
  }

  return {
    ok: false,
    status: finalStatus || 502,
    errText: finalErrText || 'unknown error',
    rawErrText: finalRawErrText,
    retryAfterMs: finalRetryAfterMs,
  };
}
