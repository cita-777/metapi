import { usesPlainApiKey } from '../originalContent.js';
import { decideOriginalResponse, originalJsonFailure, responseDebugDecision, sendOriginalJson } from '../originalResponse.js';
import { handleOriginalConversationStream } from './originalResponseStream.js';
import { prepareOriginalRequest } from '../originalRequest.js';
import { runProxyBestEffort } from '../proxyAccounting.js';
import { asTrimmedString, isRecord } from '../../shared/values.js';
import { withoutConnectionHeaders } from '../../shared/headers.js';
import { isDeepStrictEqual, TextDecoder } from 'node:util';
import { errorMessage } from '../../shared/errors.js';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { config } from '../../config.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { reportProxyAllFailed } from '../../services/alertService.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { type DownstreamFormat } from '../../transformers/shared/normalized.js';
import { promoteRequiredEndpointCandidateAfterProtocolError } from '../../transformers/shared/endpointCompatibility.js';
import { shouldForceResponsesUpstreamStream } from '../capabilities/responsesCompact.js';
import { buildClaudeCountTokensUpstreamRequest, buildUpstreamEndpointRequest, hasAssistantToolCallHistory } from '../../services/upstreamRequestBuilder.js';
import { resolveUpstreamEndpointCandidates } from '../../services/upstreamEndpointDerivation.js';
import {
  getUpstreamEndpointRuntimeStateSnapshot,
  recordUpstreamEndpointFailure,
  recordUpstreamEndpointSuccess,
} from '../../services/upstreamEndpointRuntimeMemory.js';
import {
  ensureModelAllowedForDownstreamKey,
  getDownstreamRoutingPolicy,
  recordDownstreamCostUsage,
} from '../../services/downstreamPolicyService.js';
import { executeEndpointFlow, type BuiltEndpointRequest } from '../orchestration/endpointFlow.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import { openAiChatTransformer } from '../../transformers/openai/chat/index.js';
import { anthropicMessagesTransformer } from '../../transformers/anthropic/messages/index.js';
import { shouldPreferResponsesForAnthropicContinuation } from '../../transformers/anthropic/messages/compatibility.js';
import { getProxyAuthContext, getProxyResourceOwner } from '../../middleware/auth.js';
import {
  ProxyInputFileResolutionError,
  resolveOpenAiBodyInputFiles,
} from '../../services/proxyInputFileResolver.js';
import { getOauthInfoFromAccount } from '../../services/oauth/oauthAccount.js';
import {
  collectResponsesFinalPayloadFromSse,
  collectResponsesFinalPayloadFromSseText,
  createSingleChunkStreamReader,
  looksLikeResponsesSseText,
} from '../runtime/responsesSseFinal.js';
import { geminiGenerateContentTransformer } from '../../transformers/gemini/generate-content/index.js';
import { summarizeConversationFileInputsInOpenAiBody } from '../capabilities/conversationFileCapabilities.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta } from '../firstByteTimeout.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../executors/types.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { shouldAbortSameSiteEndpointFallback } from '../../services/proxyRetryPolicy.js';
import { applyOpenAiServiceTierPolicy } from '../serviceTierPolicy.js';
import { maybeHandleWebSearchOnlySimulation } from '../webSearchSimulation.js';
import {
  acquireSurfaceChannelLease,
  bindSurfaceStickyChannel,
  buildSurfaceConcurrencyBusyMessage,
  finalizeRetryAsExecutionFailure,
  finalizeRetryAsUpstreamFailure,
  getSurfaceRequestFailure,
  handleSurfaceStreamReadError,
  buildSurfaceStickySessionKey,
  clearSurfaceStickyChannel,
  createSurfaceFailureToolkit,
  createSurfaceDispatchRequest,
  getSurfaceStickyPreferredChannelId,
  recordSurfaceSuccess,
  selectSurfaceChannelForAttempt,
  SurfaceEndpointError,
  trySurfaceOauthRefreshRecovery,
  writeNoChannelProxyLog,
} from './sharedSurface.js';
import {
  buildSurfaceProviderHeaders,
  createSurfaceDebugFinalizers,
} from './surfaceRequestContext.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import {
  buildSurfaceProxyDebugResponseHeaders,
  captureSurfaceProxyDebugSuccessResponseBody,
  parseSurfaceProxyDebugTextPayload,
  reserveSurfaceProxyDebugAttemptBase,
  safeInsertSurfaceProxyDebugAttempt,
  safeUpdateSurfaceProxyDebugAttempt,
  safeUpdateSurfaceProxyDebugCandidates,
  safeUpdateSurfaceProxyDebugSelection,
  startSurfaceProxyDebugTrace,
} from '../../services/proxyDebugTraceRuntime.js';
import {
  buildForcedChannelUnavailableMessage,
  withConversationProtocol,
  canRetryChannelSelection,
  getTesterForcedChannelId,
} from '../channelSelection.js';

function isGeminiNativeRuntimePath(path: string): boolean {
  return /\/v1beta\/models\/[^/]+:(?:streamGenerateContent|generateContent)(?:\?|$)/.test(path);
}

function buildOpenAiFinalFromGeminiNativePayload(
  payload: unknown,
  modelName: string,
  fallbackText = '',
) {
  const aggregate = geminiGenerateContentTransformer.aggregator.createState();
  for (const item of geminiGenerateContentTransformer.stream.parseJsonArrayPayload(payload)) {
    geminiGenerateContentTransformer.aggregator.apply(aggregate, item);
  }
  const geminiFinal = geminiGenerateContentTransformer.outbound.serializeAggregateResponse(aggregate);
  return openAiChatTransformer.transformFinalResponse(geminiFinal, modelName, fallbackText);
}

type GeminiNativeStreamReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel(reason?: unknown): Promise<unknown>;
  releaseLock(): void;
};

/**
 * Adapt Gemini native SSE events to OpenAI chat SSE incrementally. Native
 * Gemini chunks carry provider-specific candidate parts, so they cannot be
 * passed through the generic stream bridge directly; this reader translates
 * each complete event while retaining only the small tool-argument prefix
 * needed to avoid repeating cumulative function-call arguments.
 */
function createGeminiNativeOpenAiStreamReader(
  upstreamReader: ReadableStreamDefaultReader<Uint8Array> | undefined,
  modelName: string,
  onPayload: (payload: unknown) => void,
  onRawText: (chunk: string) => void,
): GeminiNativeStreamReader | null {
  if (!upstreamReader) return null;

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const queued: Uint8Array[] = [];
  const toolArgumentsByIndex = new Map<number, string>();
  let buffer = '';
  let finished = false;
  let doneEventQueued = false;
  let stableId = '';
  let roleSent = false;

  const finishReasonFor = (payload: unknown): string | null => {
    if (!isRecord(payload)) return null;
    const candidate = Array.isArray(payload.candidates) && isRecord(payload.candidates[0])
      ? payload.candidates[0]
      : null;
    const rawReason = asTrimmedString(candidate?.finishReason || payload.finishReason).toUpperCase();
    if (!rawReason) return null;
    if (rawReason === 'FUNCTION_CALL' || rawReason === 'TOOL_CALLS') return 'tool_calls';
    if (rawReason === 'MAX_TOKENS' || rawReason === 'LENGTH') return 'length';
    if (rawReason === 'SAFETY' || rawReason === 'RECITATION') return 'content_filter';
    return 'stop';
  };

  const serializePayload = (payload: unknown): string => {
    const normalized = buildOpenAiFinalFromGeminiNativePayload(payload, modelName);
    if (!stableId) stableId = normalized.id;

    const delta: Record<string, unknown> = {};
    if (!roleSent) {
      delta.role = 'assistant';
      roleSent = true;
    }
    if (normalized.content) delta.content = normalized.content;
    if (normalized.reasoningContent) delta.reasoning_content = normalized.reasoningContent;
    if (normalized.toolCalls.length > 0) {
      delta.tool_calls = normalized.toolCalls.map((toolCall, index) => {
        const previousArguments = toolArgumentsByIndex.get(index) || '';
        const currentArguments = toolCall.arguments;
        const argumentsDelta = currentArguments.startsWith(previousArguments)
          ? currentArguments.slice(previousArguments.length)
          : currentArguments;
        toolArgumentsByIndex.set(index, currentArguments);
        return {
          index,
          id: toolCall.id,
          type: 'function',
          function: {
            name: toolCall.name,
            ...(argumentsDelta ? { arguments: argumentsDelta } : {}),
          },
        };
      });
    }
    const finishReason = finishReasonFor(payload);
    if (finishReason) {
      return `data: ${JSON.stringify({
        id: stableId,
        object: 'chat.completion.chunk',
        created: normalized.created,
        model: normalized.model,
        choices: [{ index: 0, delta, finish_reason: finishReason }],
      })}\n\n`;
    }
    if (Object.keys(delta).length <= 0) return '';
    return `data: ${JSON.stringify({
      id: stableId,
      object: 'chat.completion.chunk',
      created: normalized.created,
      model: normalized.model,
      choices: [{ index: 0, delta, finish_reason: null }],
    })}\n\n`;
  };

  const queueParsedEvents = (input: string, flush = false) => {
    buffer += input;
    const parsed = geminiGenerateContentTransformer.stream.parseSsePayloads(
      flush ? `${buffer}\n\n` : buffer,
    );
    buffer = parsed.rest;
    for (const payload of parsed.events) {
      onPayload(payload);
      const failure = geminiGenerateContentTransformer.stream.getStreamError([payload]);
      if (failure) {
        queued.push(encoder.encode(openAiChatTransformer.stream.serializeError(failure)));
        break;
      }
      const line = serializePayload(payload);
      if (line) queued.push(encoder.encode(line));
    }
  };

  return {
    async read() {
      while (queued.length <= 0 && !finished) {
        const result = await upstreamReader.read();
        if (result.done) {
          const tail = decoder.decode();
          if (tail) {
            onRawText(tail);
            queueParsedEvents(tail, false);
          }
          queueParsedEvents('', true);
          finished = true;
          break;
        }
        const chunk = decoder.decode(result.value, { stream: true });
        if (!chunk) continue;
        onRawText(chunk);
        queueParsedEvents(chunk, false);
      }
      const value = queued.shift();
      if (value) return { done: false, value };
      if (!doneEventQueued) {
        doneEventQueued = true;
        return { done: false, value: encoder.encode('data: [DONE]\n\n') };
      }
      return { done: true };
    },
    cancel(reason?: unknown) {
      finished = true;
      return upstreamReader.cancel(reason);
    },
    releaseLock() {
      upstreamReader.releaseLock();
    },
  };
}

export async function handleChatSurfaceRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  downstreamFormat: DownstreamFormat,
) {
  const requestStartedAtMs = Date.now();
  const downstreamTransformer = downstreamFormat === 'claude'
    ? anthropicMessagesTransformer
    : openAiChatTransformer;
  const downstreamPath = downstreamFormat === 'claude' ? '/v1/messages' : '/v1/chat/completions';
  const downstreamHeaders = withoutConnectionHeaders(request.headers);
  const clientContext = detectDownstreamClientContext({
    downstreamPath,
    headers: request.headers as Record<string, unknown>,
    body: request.body,
  });
  const parsedRequestEnvelope = downstreamTransformer.transformRequest(request.body);
  if (parsedRequestEnvelope.error) {
    return reply.code(parsedRequestEnvelope.error.statusCode).send(parsedRequestEnvelope.error.payload);
  }

  const requestEnvelope = parsedRequestEnvelope.value!;
  const {
    requestedModel,
    isStream,
    upstreamBody,
    claudeOriginalBody,
  } = requestEnvelope.parsed;
  if (downstreamFormat === 'claude') {
    const handledSearch = await maybeHandleWebSearchOnlySimulation({
      app: request.server,
      request,
      reply,
      downstreamFormat: 'claude',
      body: (claudeOriginalBody || request.body || {}) as Record<string, unknown>,
      openAiBody: upstreamBody,
    });
    if (handledSearch) return;
  }
  if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;
  const forcedChannelId = getTesterForcedChannelId({
    headers: request.headers as Record<string, unknown>,
    clientIp: request.ip,
  });
  const owner = getProxyResourceOwner(request);
  let resolvedOpenAiBody = upstreamBody;
  if (owner) {
    try {
      resolvedOpenAiBody = await resolveOpenAiBodyInputFiles(upstreamBody, owner);
    } catch (error) {
      if (error instanceof ProxyInputFileResolutionError) {
        return reply.code(error.statusCode).send(error.payload);
      }
      throw error;
    }
  }
  const conversationFileSummary = summarizeConversationFileInputsInOpenAiBody(resolvedOpenAiBody);
  const hasNonImageFileInput = conversationFileSummary.hasDocument;
  const wantsContinuationAwareResponses = (
    downstreamFormat === 'claude'
    && shouldPreferResponsesForAnthropicContinuation(claudeOriginalBody)
  );
  const downstreamPolicy = withConversationProtocol(
    getDownstreamRoutingPolicy(request), downstreamFormat === 'claude' ? 'messages' : 'chat', () => ({
      hasRemoteDocumentUrl: conversationFileSummary.hasRemoteDocumentUrl,
      hasAssistantToolCallHistory: downstreamFormat === 'openai' && hasAssistantToolCallHistory(resolvedOpenAiBody),
      wantsContinuationAwareResponses,
    }),
  );
  const codexSessionCacheKey = deriveCodexSessionCacheKey({
    downstreamFormat,
    body: downstreamFormat === 'claude' ? claudeOriginalBody : request.body,
    requestedModel,
    proxyToken: getProxyAuthContext(request)?.token || null,
  });
  const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
  const maxRetries = getProxyMaxChannelRetries();
  const failureToolkit = createSurfaceFailureToolkit({
    downstreamResponse: reply.raw,
    warningScope: 'chat',
    downstreamPath,
    maxRetries,
    clientContext,
    downstreamApiKeyId,
  });
  const stickySessionKey = buildSurfaceStickySessionKey({
    clientContext,
    requestedModel,
    downstreamPath,
    downstreamApiKeyId,
  });
  const debugTrace = await startSurfaceProxyDebugTrace({
    downstreamPath,
    clientKind: clientContext.clientKind,
    sessionId: clientContext.sessionId || null,
    traceHint: clientContext.traceHint || null,
    requestedModel,
    downstreamApiKeyId,
    requestHeaders: request.headers as Record<string, unknown>,
    requestBody: request.body,
  });
  const { finalizeDebugFailure, finalizeDebugSuccess } = createSurfaceDebugFinalizers(debugTrace);

  const excludeChannelIds: number[] = [];
  let retryCount = 0;
  // 换通道重试耗尽且无剩余可用通道时，保留最近一次真实上游失败，避免退化成通用的无通道 503。
  let lastRetryFailure: { status: number; payload: unknown; upstreamPath?: string | null; reason?: string } | null = null;

  while (retryCount <= maxRetries) {
    const stickyPreferredChannelId = retryCount === 0 && forcedChannelId === null
      ? getSurfaceStickyPreferredChannelId(stickySessionKey)
      : null;
    const selected = await selectSurfaceChannelForAttempt({
      requestedModel,
      downstreamPolicy,
      excludeChannelIds,
      retryCount,
      stickySessionKey,
      forcedChannelId,
    });

    if (!selected) {
      if (lastRetryFailure) {
        await reportProxyAllFailed({
          model: requestedModel,
          reason: lastRetryFailure.reason ?? `upstream returned HTTP ${lastRetryFailure.status}`,
        });
        await finalizeDebugFailure(
          lastRetryFailure.status,
          lastRetryFailure.payload,
          lastRetryFailure.upstreamPath ?? null,
        );
        return reply.code(lastRetryFailure.status).send(lastRetryFailure.payload);
      }
      const noChannelMessage = buildForcedChannelUnavailableMessage(forcedChannelId, downstreamPolicy.protocolRouting);
      await writeNoChannelProxyLog({
        warningScope: 'chat',
        modelRequested: requestedModel,
        downstreamPath,
        errorMessage: noChannelMessage,
        retryCount,
        requestStartedAtMs,
        isStream,
        clientContext,
        downstreamApiKeyId,
      });
      await reportProxyAllFailed({
        model: requestedModel,
        reason: forcedChannelId ? noChannelMessage : 'No available channels after retries',
      });
      const payload = {
        error: { message: noChannelMessage, type: 'server_error' as const },
      };
      await finalizeDebugFailure(503, payload, null);
      return reply.code(503).send({
        error: { message: noChannelMessage, type: 'server_error' },
      });
    }

    excludeChannelIds.push(selected.channel.id);
    await safeUpdateSurfaceProxyDebugSelection(debugTrace, {
      stickySessionKey,
      stickyHitChannelId: (
        stickyPreferredChannelId && stickyPreferredChannelId === selected.channel.id
          ? stickyPreferredChannelId
          : null
      ),
      selectedChannelId: selected.channel.id,
      selectedRouteId: selected.channel.routeId,
      selectedAccountId: selected.account.id,
      selectedSiteId: selected.site.id,
      selectedSitePlatform: selected.site.platform,
    });

    const modelName = selected.actualModel || requestedModel;
    const oauth = getOauthInfoFromAccount(selected.account);
    const preserveChat = downstreamFormat === 'openai' && selected.site.preserveOriginalContent
      && usesPlainApiKey(selected);
    const serviceTierPolicy = resolvedOpenAiBody.service_tier === undefined ? undefined : applyOpenAiServiceTierPolicy({
      body: resolvedOpenAiBody,
      context: {
        requestedModel,
        actualModel: modelName,
        sitePlatform: selected.site.platform,
        accountType: oauth?.planType,
      },
      rules: config.openAiServiceTierRules,
    });
    const isCodexSite = selected.site.platform.trim().toLowerCase() === 'codex';
    let endpointCandidates = [
      ...await resolveUpstreamEndpointCandidates(
        {
          site: selected.site,
          account: selected.account,
        },
        modelName,
        downstreamFormat,
        requestedModel,
        {
          hasNonImageFileInput,
          conversationFileSummary,
          wantsContinuationAwareResponses,
        },
        {
          oauthProvider: oauth?.provider,
          protocolRouting: downstreamPolicy.protocolRouting,
          protocolSupport: selected.protocolSupport,
        },
      ),
    ];
    const endpointRuntimeContext = {
      accountId: selected.account.id,
      identityRevision: selected.sourceSnapshot?.accountIdentityRevision ?? selected.account.identityRevision,
      siteId: selected.site.id,
      modelName,
      downstreamFormat,
      requestedModelHint: requestedModel,
      requestCapabilities: {
        hasNonImageFileInput,
        conversationFileSummary,
        wantsContinuationAwareResponses,
      },
    };
    await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
      endpointCandidates,
      endpointRuntimeState: getUpstreamEndpointRuntimeStateSnapshot(endpointRuntimeContext),
      decisionSummary: {
        retryCount,
        downstreamFormat,
        stickySessionKey,
        stickyPreferredChannelId,
        oauthProvider: oauth?.provider || null,
        isCodexSite,
        wantsContinuationAwareResponses,
      },
    });
    const responseDecision = (upstream: Parameters<typeof decideOriginalResponse>[0]['upstream'], upstreamPath: string) =>
      decideOriginalResponse({ selected, downstreamPath, upstreamPath, upstream, shape: isStream ? 'sse' : 'json' });
    const executeEndpointResultForSiteApiBaseUrl = async (siteApiBaseUrl: string) => {
      const forceResponsesUpstreamStream = shouldForceResponsesUpstreamStream({
        sitePlatform: selected.site.platform,
        isCompactRequest: false,
      });
      const buildEndpointRequest = (
        endpoint: 'chat' | 'messages' | 'responses',
        options: { forceNormalizeClaudeBody?: boolean } = {},
      ) => {
        const upstreamStream = isStream || (forceResponsesUpstreamStream && endpoint === 'responses');
        const policy = endpoint === 'responses' || (endpoint === 'chat' && preserveChat) ? serviceTierPolicy : undefined;
        if (policy && !policy.ok) {
          const error = new SiteApiEndpointRequestError(policy.payload.error.message, {
            status: policy.statusCode,
            rawErrText: JSON.stringify(policy.payload),
          });
          (error as SiteApiEndpointRequestError & { serviceTierBlocked?: boolean }).serviceTierBlocked = true;
          throw error;
        }
        const endpointRequest = buildUpstreamEndpointRequest({
          endpoint,
          modelName,
          stream: upstreamStream,
          tokenValue: selected.tokenValue,
          oauthProvider: oauth?.provider,
          oauthProjectId: oauth?.projectId,
          siteId: selected.site.id,
          sitePlatform: selected.site.platform,
          siteUrl: siteApiBaseUrl,
          openaiBody: policy?.body ?? resolvedOpenAiBody,
          downstreamFormat,
          claudeOriginalBody,
          forceNormalizeClaudeBody: options.forceNormalizeClaudeBody,
          downstreamHeaders,
          providerHeaders: buildSurfaceProviderHeaders(selected.account, downstreamHeaders),
          codexSessionCacheKey,
        });
        return {
          endpoint,
          path: endpointRequest.path,
          headers: endpointRequest.headers,
          body: endpointRequest.body as Record<string, unknown>,
          runtime: endpointRequest.runtime,
        };
      };
      const dispatchRequest = createSurfaceDispatchRequest({
        dispatchTrace: failureToolkit.dispatchTrace,
        site: selected.site,
        siteUrl: siteApiBaseUrl,
        accountExtraConfig: selected.account.extraConfig,
      });
      const endpointStrategy = downstreamTransformer.compatibility.createEndpointStrategy({
        downstreamFormat,
        endpointCandidates,
        modelName,
        requestedModelHint: requestedModel,
        sitePlatform: selected.site.platform,
        isStream: isStream || forceResponsesUpstreamStream,
        buildRequest: ({ endpoint, forceNormalizeClaudeBody }) => buildEndpointRequest(
          endpoint,
          { forceNormalizeClaudeBody },
        ),
        dispatchRequest,
      });
      const tryRecover = async (ctx: Parameters<NonNullable<typeof endpointStrategy.tryRecover>>[0]) => {
        if ((ctx.response.status === 401 || ctx.response.status === 403) && oauth) {
          const recovered = await trySurfaceOauthRefreshRecovery({
            ctx,
            selected,
            siteUrl: siteApiBaseUrl,
            buildRequest: (endpoint) => buildEndpointRequest(endpoint),
            dispatchRequest,
          });
          if (recovered?.upstream?.ok) {
            return recovered;
          }
        }
        return endpointStrategy.tryRecover(ctx);
      };
      const debugAttemptBase = reserveSurfaceProxyDebugAttemptBase(debugTrace, endpointCandidates.length);
      return executeEndpointFlow({
        siteUrl: siteApiBaseUrl,
        disableCrossProtocolFallback: config.disableCrossProtocolFallback,
        firstByteTimeoutMs: Math.max(0, Math.trunc(config.proxyFirstByteTimeoutSec * 1000)),
        endpointCandidates,
        buildRequest: (endpoint) => buildEndpointRequest(endpoint),
        prepareRequest: (built) => prepareOriginalRequest(built, {
          request, downstreamPath, requestedModel, model: modelName, selected,
          policy: preserveChat && serviceTierPolicy?.ok && serviceTierPolicy.requiresProcessedBody,
          streamChanged: built.runtime?.stream !== isStream,
          files: selected.site.preserveOriginalContent && !isDeepStrictEqual(upstreamBody, resolvedOpenAiBody),
        }),
        dispatchRequest,
        tryRecover,
        shouldAbortRemainingEndpoints: (ctx) => shouldAbortSameSiteEndpointFallback(
          ctx.response.status,
          ctx.rawErrText || ctx.errText,
        ),
        onAttemptFailure: async (ctx) => {
          const memoryWrite = recordUpstreamEndpointFailure({
            ...endpointRuntimeContext,
            requestPath: ctx.request.path,
            endpoint: ctx.request.endpoint,
            status: ctx.response.status,
            errorText: ctx.rawErrText,
          });
          await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
            attemptIndex: debugAttemptBase + ctx.endpointIndex,
            endpoint: ctx.request.endpoint,
            requestPath: ctx.request.path,
            targetUrl: ctx.targetUrl,
            runtimeExecutor: ctx.request.runtime?.executor || 'default',
            requestHeaders: ctx.request.headers,
            requestBody: ctx.request.body,
            responseStatus: ctx.response.status,
            responseHeaders: buildSurfaceProxyDebugResponseHeaders(ctx.response),
            responseBody: parseSurfaceProxyDebugTextPayload(ctx.rawErrText),
            rawErrorText: ctx.rawErrText,
            recoverApplied: ctx.recoverApplied === true,
            downgradeDecision: false,
            downgradeReason: null,
            memoryWrite: responseDebugDecision(responseDecision(ctx.response, ctx.request.path), memoryWrite),
          });
        },
        onAttemptSuccess: async (ctx) => {
          const memoryWrite = recordUpstreamEndpointSuccess({
            ...endpointRuntimeContext,
            requestPath: ctx.request.path,
            endpoint: ctx.request.endpoint,
          });
          const decision = responseDecision(ctx.response, ctx.request.path);
          const responseBody = decision.mode === 'original' ? null : await captureSurfaceProxyDebugSuccessResponseBody(debugTrace, ctx);
          await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
            attemptIndex: debugAttemptBase + ctx.endpointIndex,
            endpoint: ctx.request.endpoint,
            requestPath: ctx.request.path,
            targetUrl: ctx.targetUrl,
            runtimeExecutor: ctx.request.runtime?.executor || 'default',
            requestHeaders: ctx.request.headers,
            requestBody: ctx.request.body,
            responseStatus: ctx.response.status,
            responseHeaders: buildSurfaceProxyDebugResponseHeaders(ctx.response),
            responseBody,
            rawErrorText: null,
            recoverApplied: ctx.recoverApplied === true,
            downgradeDecision: false,
            downgradeReason: null,
            memoryWrite: responseDebugDecision(decision, memoryWrite),
          });
        },
        shouldDowngrade: endpointStrategy.shouldDowngrade,
        onDowngrade: async (ctx) => {
          promoteRequiredEndpointCandidateAfterProtocolError(endpointCandidates, {
            currentEndpoint: ctx.request.endpoint,
            upstreamErrorText: ctx.rawErrText,
          });
          await safeUpdateSurfaceProxyDebugAttempt(debugTrace, debugAttemptBase + ctx.endpointIndex, {
            downgradeDecision: true,
            downgradeReason: ctx.errText,
            rawErrorText: ctx.rawErrText,
          });
          return failureToolkit.log({
            selected,
            modelRequested: requestedModel,
            status: 'failed',
            httpStatus: ctx.response.status,
            latencyMs: Date.now() - startTime,
            errorMessage: ctx.errText,
            retryCount,
          });
        },
      });
    };
    let startTime = Date.now();
    const leaseResult = await acquireSurfaceChannelLease({
      stickySessionKey,
      selected,
    });
    if (leaseResult.status === 'timeout') {
      clearSurfaceStickyChannel({
        stickySessionKey,
        selected,
      });
      const busyMessage = buildSurfaceConcurrencyBusyMessage(leaseResult.scope || 'channel', leaseResult.waitMs);
      await failureToolkit.log({
        selected,
        modelRequested: requestedModel,
        status: 'failed',
        httpStatus: 503,
        latencyMs: leaseResult.waitMs,
        errorMessage: busyMessage,
        retryCount,
      });
      // 繁忙只说明没排上队，不盖掉之前通道返回的真实错误。
      lastRetryFailure ??= {
        status: 503,
        payload: { error: { message: busyMessage, type: 'server_error' as const } },
        reason: busyMessage,
      };
      if (canRetryChannelSelection(retryCount, forcedChannelId)) {
        retryCount += 1;
        continue;
      }
      await finalizeDebugFailure(
        lastRetryFailure.status,
        lastRetryFailure.payload,
        lastRetryFailure.upstreamPath ?? null,
      );
      return reply.code(lastRetryFailure.status).send(lastRetryFailure.payload);
    }
    const channelLease = leaseResult.lease;

    try {
      const endpointResult = await runWithSiteApiEndpointPool(selected.site, async (target) => {
        const result = await executeEndpointResultForSiteApiBaseUrl(target.baseUrl);
        if (!result.ok) throw new SurfaceEndpointError(result);
        return result;
      });

      const upstream = endpointResult.upstream;
      const successfulUpstreamPath = endpointResult.upstreamPath;
      const firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;
      const decision = responseDecision(upstream, successfulUpstreamPath);
      if (isStream && decision.mode === 'original') {
        const retry = await handleOriginalConversationStream({
          request, reply, upstream, decision, selected, stickySessionKey, requestedModel, modelName, startTime,
          upstreamPath: successfulUpstreamPath, firstByteLatencyMs, retryCount, forcedChannelId, failureToolkit, debugTrace,
        });
        if (!retry) return;
        lastRetryFailure = retry;
        retryCount += 1;
        continue;
      }

      if (isStream) {
        const upstreamContentType = (upstream.headers.get('content-type') || '').toLowerCase();
        let streamStarted = false;
        const startSseResponse = () => {
          if (streamStarted) return;
          streamStarted = true;
          reply.hijack();
          reply.raw.statusCode = 200;
          reply.raw.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
          reply.raw.setHeader('Cache-Control', 'no-cache, no-transform');
          reply.raw.setHeader('Connection', 'keep-alive');
          reply.raw.setHeader('X-Accel-Buffering', 'no');
        };

        let parsedUsage = parseProxyUsage(null);
        let upstreamUsagePresent = false;
        const recordStreamFailure = (message: string | null, latencyMs: number, runtimeFailureStatus?: number) =>
          failureToolkit.recordStreamFailure({
            selected, requestedModel, modelName, errorMessage: message, latencyMs, retryCount, runtimeFailureStatus,
            requestStartedAtMs: startTime, upstreamPath: successfulUpstreamPath, firstByteLatencyMs,
            parsedUsage, upstreamUsagePresent, upstreamHeaders: upstream.headers,
            downstreamEnded: reply.raw.writableEnded,
            recordDownstreamCost: (cost) => recordDownstreamCostUsage(request, cost),
          });
        const recordStreamSuccess = async (latencyMs: number) => {
          await recordSurfaceSuccess({
            selected,
            requestedModel,
            modelName,
            parsedUsage,
            upstreamUsagePresent,
            upstreamHeaders: upstream.headers,
            requestStartedAtMs: startTime,
            isStream: true,
            downstreamEnded: reply.raw.writableEnded,
            firstByteLatencyMs,
            latencyMs,
            retryCount,
            upstreamPath: successfulUpstreamPath,
            logSuccess: failureToolkit.log,
            recordDownstreamCost: (estimatedCost) => {
              recordDownstreamCostUsage(request, estimatedCost);
            },
            bestEffortMetrics: {
              errorLabel: '[proxy/chat] failed to record success metrics',
            },
          });
        };

        const writeLines = (lines: string[]) => {
          startSseResponse();
          for (const line of lines) {
            reply.raw.write(line);
          }
        };
        const streamResponse = {
          end() {
            if (streamStarted) {
              reply.raw.end();
            }
          },
        };
        const streamSession = openAiChatTransformer.proxyStream.createSession({
          downstreamFormat,
          modelName,
          successfulUpstreamPath,
          getStreamUsage: () => requestEnvelope.protocol === 'openai/chat'
            && requestEnvelope.metadata?.streamOptionsIncludeUsage === true && upstreamUsagePresent
            ? parsedUsage
            : undefined,
          onParsedPayload: (payload) => {
            if (payload && typeof payload === 'object') {
              upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(payload);
              parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(payload));
            }
          },
          writeLines,
          writeRaw: (chunk) => {
            startSseResponse();
            reply.raw.write(chunk);
          },
        });
        let rawText = '';
        if (isGeminiNativeRuntimePath(successfulUpstreamPath)) {
          const nativeReader = createGeminiNativeOpenAiStreamReader(
            getRuntimeResponseReader(upstream),
            modelName,
            (payload) => {
              upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(payload);
              parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(payload));
            },
            (chunk) => {
              if (debugTrace?.options.captureStreamChunks) rawText += chunk;
            },
          );
          const streamResult = await streamSession.run(nativeReader, streamResponse).catch((error) =>
            handleSurfaceStreamReadError(error, reply.raw.headersSent));
          const latency = Date.now() - startTime;
          if (streamResult.status === 'failed') {
            clearSurfaceStickyChannel({
              stickySessionKey,
              selected,
            });
            await recordStreamFailure(streamResult.errorMessage, latency, 502);
            await finalizeDebugFailure(502, {
              error: {
                message: streamResult.errorMessage,
                type: 'stream_error',
              },
            }, successfulUpstreamPath);
            if (!streamStarted) {
              return reply.code(502).send({
                error: {
                  message: streamResult.errorMessage,
                  type: 'upstream_error',
                },
              });
            }
            return;
          }
          await recordStreamSuccess(latency);
          await finalizeDebugSuccess(
            200,
            successfulUpstreamPath,
            buildSurfaceProxyDebugResponseHeaders(upstream),
            debugTrace?.options.captureStreamChunks
              ? rawText
              : {
                stream: true,
                usage: parsedUsage,
              },
          );
          bindSurfaceStickyChannel({
            stickySessionKey,
            selected,
          });
          return;
        }
        if (!upstreamContentType.includes('text/event-stream')) {
          const fallbackText = await readRuntimeResponseText(upstream);
          rawText = fallbackText;
          if (looksLikeResponsesSseText(fallbackText)) {
            failureToolkit.dispatchTrace.markSse();
            const streamResult = await streamSession.run(
              createSingleChunkStreamReader(fallbackText),
              streamResponse,
            ).catch((error) =>
              handleSurfaceStreamReadError(error, reply.raw.headersSent));
            const latency = Date.now() - startTime;
            if (streamResult.status === 'failed') {
              clearSurfaceStickyChannel({
                stickySessionKey,
                selected,
              });
              await recordStreamFailure(streamResult.errorMessage, latency);
              await finalizeDebugFailure(502, {
                error: {
                  message: streamResult.errorMessage,
                  type: 'stream_error',
                },
              }, successfulUpstreamPath);
              if (!streamStarted) {
                return reply.code(502).send({
                  error: {
                    message: streamResult.errorMessage,
                    type: 'upstream_error',
                  },
                });
              }
              return;
            }
            await recordStreamSuccess(latency);
            await finalizeDebugSuccess(
              200,
              successfulUpstreamPath,
              buildSurfaceProxyDebugResponseHeaders(upstream),
              debugTrace?.options.captureStreamChunks
                ? fallbackText
                : {
                  stream: true,
                  usage: parsedUsage,
                },
            );
            bindSurfaceStickyChannel({
              stickySessionKey,
              selected,
            });
            return;
          }
          let fallbackData: unknown = null;
          try {
            fallbackData = JSON.parse(fallbackText);
          } catch {
            fallbackData = fallbackText;
          }
          upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(fallbackData);
          parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(fallbackData));
          const latency = Date.now() - startTime;
          const failure = detectProxyFailure({ rawText, usage: parsedUsage });
          if (failure) {
            clearSurfaceStickyChannel({
              stickySessionKey,
              selected,
            });
            const failureOutcome = await failureToolkit.handleDetectedFailure({
              selected,
              requestedModel,
              modelName,
              failure,
              latencyMs: latency,
              retryCount,
              promptTokens: parsedUsage.promptTokens,
              completionTokens: parsedUsage.completionTokens,
              totalTokens: parsedUsage.totalTokens,
              upstreamPath: successfulUpstreamPath,
            });
            const terminalFailureOutcome = failureOutcome.action === 'retry'
              ? (canRetryChannelSelection(retryCount, forcedChannelId)
                ? null
                : finalizeRetryAsUpstreamFailure(failure.status, failure.reason))
              : failureOutcome;
            if (!terminalFailureOutcome) {
              lastRetryFailure = {
                ...finalizeRetryAsUpstreamFailure(failure.status, failure.reason),
                upstreamPath: successfulUpstreamPath,
              };
              retryCount += 1;
              continue;
            }
            await finalizeDebugFailure(
              terminalFailureOutcome.status,
              terminalFailureOutcome.payload,
              successfulUpstreamPath,
            );
            return reply.code(terminalFailureOutcome.status).send(terminalFailureOutcome.payload);
          }

          const streamResult = streamSession.consumeUpstreamFinalPayload(fallbackData, fallbackText, streamResponse);
          if (streamResult.status === 'failed') {
            clearSurfaceStickyChannel({
              stickySessionKey,
              selected,
            });
            await recordStreamFailure(streamResult.errorMessage, latency, 502);
            await finalizeDebugFailure(502, {
              error: {
                message: streamResult.errorMessage,
                type: 'stream_error',
              },
            }, successfulUpstreamPath);
            if (!streamStarted) {
              return reply.code(502).send({
                error: {
                  message: streamResult.errorMessage,
                  type: 'upstream_error',
                },
              });
            }
            return;
          }
          await recordStreamSuccess(latency);
          await finalizeDebugSuccess(
            200,
            successfulUpstreamPath,
            buildSurfaceProxyDebugResponseHeaders(upstream),
            debugTrace?.options.captureStreamChunks
              ? fallbackText
              : {
                stream: true,
                usage: parsedUsage,
              },
          );
          bindSurfaceStickyChannel({
            stickySessionKey,
            selected,
          });
          return;
        } else {
          const baseReader = getRuntimeResponseReader(upstream);
          const decoder = new TextDecoder();
          const reader = baseReader
            ? {
              async read() {
                const result = await baseReader.read();
                if (debugTrace?.options.captureStreamChunks && result.value) {
                  rawText += decoder.decode(result.value, { stream: true });
                }
                return result;
              },
              async cancel(reason?: unknown) {
                return baseReader.cancel(reason);
              },
              releaseLock() {
                return baseReader.releaseLock();
              },
            }
            : baseReader;
          const streamResult = await streamSession.run(reader, streamResponse).catch((error) =>
            handleSurfaceStreamReadError(error, reply.raw.headersSent));
          rawText += decoder.decode();

          const latency = Date.now() - startTime;
          if (streamResult.status === 'failed') {
            clearSurfaceStickyChannel({
              stickySessionKey,
              selected,
            });
            await recordStreamFailure(streamResult.errorMessage, latency, 502);
            await finalizeDebugFailure(502, {
              error: {
                message: streamResult.errorMessage,
                type: 'stream_error',
              },
            }, successfulUpstreamPath);
            if (!streamStarted) {
              return reply.code(502).send({
                error: {
                  message: streamResult.errorMessage,
                  type: 'upstream_error',
                },
              });
            }
            return;
          }

          // Once SSE has been hijacked and streamed downstream, we can no longer
          // safely fall back to an HTTP error response or retry by switching the
          // channel mid-flight. Stream-level failures must be handled in-band by
          // the proxy stream session itself.
        }

        const latency = Date.now() - startTime;
        await recordStreamSuccess(latency);
        await finalizeDebugSuccess(
          200,
          successfulUpstreamPath,
          buildSurfaceProxyDebugResponseHeaders(upstream),
          debugTrace?.options.captureStreamChunks
            ? rawText
            : {
              stream: true,
              usage: parsedUsage,
            },
        );
        bindSurfaceStickyChannel({
          stickySessionKey,
          selected,
        });
        return;
      }

      const upstreamContentType = (upstream.headers.get('content-type') || '').toLowerCase();
      let rawText = '';
      let upstreamData: unknown;
      let collected: ReturnType<typeof collectResponsesFinalPayloadFromSseText> | undefined;
      if (upstreamContentType.includes('text/event-stream') && successfulUpstreamPath.endsWith('/responses')) {
        collected = await collectResponsesFinalPayloadFromSse(upstream, modelName);
        rawText = collected.rawText;
        upstreamData = collected.payload;
      } else {
        rawText = await readRuntimeResponseText(upstream, { preserveUtf8: decision.mode === 'original', strict: decision.mode === 'original' });
        if (looksLikeResponsesSseText(rawText)) {
          failureToolkit.dispatchTrace.markSse();
          collected = collectResponsesFinalPayloadFromSseText(rawText, modelName);
          upstreamData = collected.payload;
        } else {
          upstreamData = rawText;
          try {
            upstreamData = JSON.parse(decision.mode === 'original' ? rawText.replace(/^\uFEFF/, '') : rawText);
          } catch {
            upstreamData = rawText;
          }
        }
      }

      const latency = Date.now() - startTime;
      const parsedUsage = collected?.parsedUsage ?? parseProxyUsage(upstreamData);
      const upstreamUsagePresent = hasProxyUsagePayload(upstreamData);
      const original = !collected && decision.mode === 'original' ? decision : undefined;
      const failure = detectProxyFailure({ rawText, usage: parsedUsage }) ?? (original && originalJsonFailure(upstreamData));
      if (failure) {
        clearSurfaceStickyChannel({
          stickySessionKey,
          selected,
        });
        const failureOutcome = await failureToolkit.handleDetectedFailure({
          selected,
          requestedModel,
          modelName,
          failure,
          latencyMs: latency,
          retryCount,
          promptTokens: parsedUsage.promptTokens,
          completionTokens: parsedUsage.completionTokens,
          totalTokens: parsedUsage.totalTokens,
          upstreamPath: successfulUpstreamPath,
        });
        const terminalFailureOutcome = failureOutcome.action === 'retry'
          ? (canRetryChannelSelection(retryCount, forcedChannelId)
            ? null
            : finalizeRetryAsUpstreamFailure(failure.status, failure.reason))
          : failureOutcome;
        if (!terminalFailureOutcome) {
          lastRetryFailure = {
            ...finalizeRetryAsUpstreamFailure(failure.status, failure.reason),
            upstreamPath: successfulUpstreamPath,
          };
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(
          terminalFailureOutcome.status,
          terminalFailureOutcome.payload,
          successfulUpstreamPath,
        );
        return reply.code(terminalFailureOutcome.status).send(terminalFailureOutcome.payload);
      }
      const downstreamResponse = original ? upstreamData : downstreamTransformer.serializeFinalResponse(
        isGeminiNativeRuntimePath(successfulUpstreamPath)
          ? buildOpenAiFinalFromGeminiNativePayload(upstreamData, modelName, rawText)
          : downstreamTransformer.transformFinalResponse(upstreamData, modelName, rawText),
        parsedUsage,
      );
      await recordSurfaceSuccess({
        selected,
        requestedModel,
        modelName,
        parsedUsage,
        upstreamUsagePresent,
        upstreamHeaders: upstream.headers,
        requestStartedAtMs: startTime,
        isStream: false,
        outcome: original ? { status: 'success', httpStatus: upstream.status, errorMessage: null } : undefined,
        firstByteLatencyMs,
        latencyMs: latency,
        retryCount,
        upstreamPath: successfulUpstreamPath,
        logSuccess: failureToolkit.log,
        recordDownstreamCost: (estimatedCost) => {
          recordDownstreamCostUsage(request, estimatedCost);
        },
        bestEffortMetrics: {
          errorLabel: '[proxy/chat] failed to record success metrics',
        },
      });
      await finalizeDebugSuccess(
        upstream.status,
        successfulUpstreamPath,
        buildSurfaceProxyDebugResponseHeaders(upstream),
        downstreamResponse,
      );
      bindSurfaceStickyChannel({
        stickySessionKey,
        selected,
      });

      return original ? sendOriginalJson(reply, upstream, original, rawText) : reply.send(downstreamResponse);
    } catch (err: any) {
      clearSurfaceStickyChannel({
        stickySessionKey,
        selected,
      });
      const endpointFailureStatus = typeof err?.status === 'number' ? err.status : null;
      if (err?.siteConcurrencyTimeout === true) {
        const failure = getSurfaceRequestFailure(err);
        await failureToolkit.log({
          selected,
          modelRequested: requestedModel,
          status: 'failed',
          httpStatus: failure.status,
          isStream,
          latencyMs: Date.now() - startTime,
          errorMessage: failure.message,
          retryCount,
        });
        // 繁忙只说明没排上队，不盖掉之前通道返回的真实错误。
        lastRetryFailure ??= {
          status: failure.status,
          payload: { error: { message: failure.message, type: 'server_error' as const } },
          reason: failure.message,
        };
        if (canRetryChannelSelection(retryCount, forcedChannelId)) {
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(
          lastRetryFailure.status,
          lastRetryFailure.payload,
          lastRetryFailure.upstreamPath ?? null,
        );
        return reply.code(lastRetryFailure.status).send(lastRetryFailure.payload);
      }
      const isSiteApiEndpointFailure = (
        err instanceof SiteApiEndpointRequestError
        || err?.name === 'SiteApiEndpointRequestError'
        || err?.siteApiEndpointUpstreamFailure === true
        || err?.serviceTierBlocked === true
        || (endpointFailureStatus !== null && endpointFailureStatus >= 500)
      );
      if (err?.serviceTierBlocked === true) {
        let payload: unknown = null;
        try {
          payload = JSON.parse(err.rawErrText || '');
        } catch {
          payload = {
            error: {
              message: errorMessage(err, 'service_tier is blocked by policy'),
              type: 'invalid_request_error',
            },
          };
        }
        await finalizeDebugFailure(endpointFailureStatus || 400, payload, null);
        return reply.code(endpointFailureStatus || 400).send(payload);
      }
      if (isSiteApiEndpointFailure) {
        const message = errorMessage(err, 'unknown error');
        const failureOutcome = await failureToolkit.handleUpstreamFailure({
          selected,
          request,
          requestStartedAtMs: startTime,
          aggregateFailure: err instanceof SurfaceEndpointError ? err.aggregateFailure : undefined,
          requestedModel,
          modelName,
          status: endpointFailureStatus || 502,
          errText: message,
          rawErrText: err.rawErrText || message,
          attemptTimedOut: getSurfaceRequestFailure(err).attemptTimedOut,
          isStream,
          latencyMs: Date.now() - startTime,
          retryCount,
        });
        const terminalFailureOutcome = failureOutcome.action === 'retry'
          ? (canRetryChannelSelection(retryCount, forcedChannelId)
            ? null
            : finalizeRetryAsUpstreamFailure(endpointFailureStatus || 502, message))
          : failureOutcome;
        if (!terminalFailureOutcome) {
          lastRetryFailure = {
            ...finalizeRetryAsUpstreamFailure(endpointFailureStatus || 502, message),
            ...(endpointFailureStatus ? {} : { reason: message }),
          };
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(
          terminalFailureOutcome.status,
          terminalFailureOutcome.payload,
          null,
        );
        return reply.code(terminalFailureOutcome.status).send(terminalFailureOutcome.payload);
      }
      const message = errorMessage(err, 'network failure');
      const failureOutcome = await failureToolkit.handleExecutionError({
        selected,
        requestedModel,
        modelName,
        errorMessage: message,
        isStream,
        latencyMs: Date.now() - startTime,
        retryCount,
      });
      const terminalFailureOutcome = failureOutcome.action === 'retry'
        ? (canRetryChannelSelection(retryCount, forcedChannelId)
          ? null
          : finalizeRetryAsExecutionFailure(message))
        : failureOutcome;
      if (!terminalFailureOutcome) {
        lastRetryFailure = { ...finalizeRetryAsExecutionFailure(message), reason: message };
        retryCount += 1;
        continue;
      }
      await finalizeDebugFailure(
        terminalFailureOutcome.status,
        terminalFailureOutcome.payload,
        null,
      );
      return reply.code(terminalFailureOutcome.status).send(terminalFailureOutcome.payload);
      } finally {
        channelLease.release();
      }
    }
}

function deriveCodexSessionCacheKey(input: {
  downstreamFormat: DownstreamFormat | 'responses';
  body: unknown;
  requestedModel: string;
  proxyToken: string | null;
}): string | null {
  if (isRecord(input.body)) {
    if (input.downstreamFormat === 'claude' && isRecord(input.body.metadata)) {
      const userId = asTrimmedString(input.body.metadata.user_id);
      if (userId) return `${input.requestedModel}:claude:${userId}`;
    }
    const promptCacheKey = asTrimmedString(input.body.prompt_cache_key);
    if (promptCacheKey) return `${input.requestedModel}:responses:${promptCacheKey}`;
  }

  const proxyToken = input.proxyToken?.trim();
  if (proxyToken) {
    return `${input.requestedModel}:proxy:${proxyToken}`;
  }

  return null;
}

export async function handleClaudeCountTokensSurfaceRequest(
  request: FastifyRequest,
  reply: FastifyReply,
) {
  const requestStartedAtMs = Date.now();
  const rawBody = isRecord(request.body) ? { ...request.body } : null;
  if (!rawBody) {
    return reply.code(400).send({
      error: {
        message: 'Request body must be a JSON object',
        type: 'invalid_request_error',
      },
    });
  }

  const requestedModel = asTrimmedString(rawBody.model);
  if (!requestedModel) {
    return reply.code(400).send({
      error: {
        message: 'model is required',
        type: 'invalid_request_error',
      },
    });
  }

  if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;
  const downstreamPath = '/v1/messages/count_tokens';
  const clientContext = detectDownstreamClientContext({
    downstreamPath,
    headers: request.headers as Record<string, unknown>,
    body: rawBody,
  });
  const downstreamPolicy = withConversationProtocol(getDownstreamRoutingPolicy(request), 'messages');
  const forcedChannelId = getTesterForcedChannelId({
    headers: request.headers as Record<string, unknown>,
    clientIp: request.ip,
  });
  const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
  const maxRetries = getProxyMaxChannelRetries();
  const failureToolkit = createSurfaceFailureToolkit({
    warningScope: 'chat',
    downstreamPath,
    maxRetries,
    clientContext,
    downstreamApiKeyId,
  });
  const stickySessionKey = buildSurfaceStickySessionKey({
    clientContext,
    requestedModel,
    downstreamPath,
    downstreamApiKeyId,
  });
  const debugTrace = await startSurfaceProxyDebugTrace({
    downstreamPath,
    clientKind: clientContext.clientKind,
    sessionId: clientContext.sessionId || null,
    traceHint: clientContext.traceHint || null,
    requestedModel,
    downstreamApiKeyId,
    requestHeaders: request.headers as Record<string, unknown>,
    requestBody: rawBody,
  });
  const { finalizeDebugFailure, finalizeDebugSuccess } = createSurfaceDebugFinalizers(debugTrace);
  const excludeChannelIds: number[] = [];
  let retryCount = 0;
  let unloggedAttempts = 0;

  while (retryCount <= maxRetries) {
    const stickyPreferredChannelId = retryCount === 0 && forcedChannelId === null
      ? getSurfaceStickyPreferredChannelId(stickySessionKey)
      : null;
    const selected = await selectSurfaceChannelForAttempt({
      requestedModel,
      downstreamPolicy,
      excludeChannelIds,
      retryCount,
      stickySessionKey,
      forcedChannelId,
    });

    if (!selected) {
      const noChannelMessage = buildForcedChannelUnavailableMessage(forcedChannelId, downstreamPolicy.protocolRouting);
      await writeNoChannelProxyLog({
        warningScope: 'chat',
        modelRequested: requestedModel,
        downstreamPath,
        errorMessage: noChannelMessage,
        retryCount,
        unloggedAttempts,
        requestStartedAtMs,
        isStream: false,
        clientContext,
        downstreamApiKeyId,
      });
      await reportProxyAllFailed({
        model: requestedModel,
        reason: forcedChannelId ? noChannelMessage : 'No available channels after retries',
      });
      await finalizeDebugFailure(503, {
        error: { message: noChannelMessage, type: 'server_error' },
      });
      return reply.code(503).send({
        error: { message: noChannelMessage, type: 'server_error' },
      });
    }

    excludeChannelIds.push(selected.channel.id);
    await safeUpdateSurfaceProxyDebugSelection(debugTrace, {
      stickySessionKey,
      stickyHitChannelId: (
        stickyPreferredChannelId && stickyPreferredChannelId === selected.channel.id
          ? stickyPreferredChannelId
          : null
      ),
      selectedChannelId: selected.channel.id,
      selectedRouteId: selected.channel.routeId,
      selectedAccountId: selected.account.id,
      selectedSiteId: selected.site.id,
      selectedSitePlatform: selected.site.platform,
    });
    const modelName = selected.actualModel || requestedModel;
    const endpointRuntimeContext = {
      siteId: selected.site.id,
      modelName,
      downstreamFormat: 'claude' as const,
      requestedModelHint: requestedModel,
    };
    const endpointCandidates = await resolveUpstreamEndpointCandidates(
      {
        site: selected.site,
        account: selected.account,
      },
      modelName,
      'claude',
      requestedModel,
      undefined,
      {
        requestKind: 'claude-count-tokens',
        protocolRouting: downstreamPolicy.protocolRouting,
        protocolSupport: selected.protocolSupport,
      },
    );
    await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
      endpointCandidates,
      endpointRuntimeState: getUpstreamEndpointRuntimeStateSnapshot(endpointRuntimeContext),
      decisionSummary: {
        retryCount,
        stickySessionKey,
        stickyPreferredChannelId,
        countTokens: true,
      },
    });
    if (endpointCandidates.length === 0) {
      if (canRetryChannelSelection(retryCount, forcedChannelId)) {
        retryCount += 1;
        unloggedAttempts += 1;
        continue;
      }
      await finalizeDebugFailure(501, {
        error: {
          message: 'Claude count_tokens compatibility is not implemented for this upstream',
          type: 'invalid_request_error',
        },
      });
      return reply.code(501).send({
        error: {
          message: 'Claude count_tokens compatibility is not implemented for this upstream',
          type: 'invalid_request_error',
        },
      });
    }
    const oauth = getOauthInfoFromAccount(selected.account);
    const startTime = Date.now();
    const leaseResult = await acquireSurfaceChannelLease({
      stickySessionKey,
      selected,
    });
    if (leaseResult.status === 'timeout') {
      clearSurfaceStickyChannel({
        stickySessionKey,
        selected,
      });
      const busyMessage = buildSurfaceConcurrencyBusyMessage(leaseResult.scope || 'channel', leaseResult.waitMs);
      await failureToolkit.log({
        selected,
        modelRequested: requestedModel,
        status: 'failed',
        httpStatus: 503,
        latencyMs: leaseResult.waitMs,
        errorMessage: busyMessage,
        retryCount,
      });
      if (canRetryChannelSelection(retryCount, forcedChannelId)) {
        retryCount += 1;
        continue;
      }
      await finalizeDebugFailure(503, {
        error: {
          message: busyMessage,
          type: 'server_error',
        },
      });
      return reply.code(503).send({
        error: {
          message: busyMessage,
          type: 'server_error',
        },
      });
    }
    const channelLease = leaseResult.lease;

    const buildRequest = () => {
      const upstreamRequest = buildClaudeCountTokensUpstreamRequest({
        modelName,
        tokenValue: selected.tokenValue,
        oauthProvider: oauth?.provider,
        sitePlatform: selected.site.platform,
        claudeBody: rawBody,
        downstreamHeaders: request.headers as Record<string, unknown>,
      });
      return {
        endpoint: 'messages' as const,
        path: upstreamRequest.path,
        headers: upstreamRequest.headers,
        body: upstreamRequest.body,
        runtime: upstreamRequest.runtime,
      };
    };

    try {
      const countTokensResult = await runWithSiteApiEndpointPool(selected.site, async (target) => {
        let upstreamRequest = prepareOriginalRequest(buildRequest(), {
          request, downstreamPath, requestedModel, model: modelName, selected,
        });
        const dispatch = createSurfaceDispatchRequest({
          dispatchTrace: failureToolkit.dispatchTrace,
          site: selected.site,
          siteUrl: target.baseUrl,
          accountExtraConfig: selected.account.extraConfig,
        });
        const dispatchRequest = (built: BuiltEndpointRequest, targetUrl?: string) => fetchWithObservedFirstByte(
          (signal) => dispatch(built, targetUrl, signal),
          { firstByteTimeoutMs: config.proxyFirstByteTimeoutSec * 1000 },
        );
        let upstream = await dispatchRequest(upstreamRequest);
        let recoverApplied = false;

        if ((upstream.status === 401 || upstream.status === 403) && oauth) {
          const recoverContext = {
            request: upstreamRequest,
            response: upstream,
            rawErrText: '',
          };
          const recovered = await trySurfaceOauthRefreshRecovery({
            ctx: recoverContext,
            selected,
            siteUrl: target.baseUrl,
            buildRequest: () => buildRequest(),
            dispatchRequest,
            captureFailureBody: false,
          });
          if (recovered?.upstream?.ok) {
            upstreamRequest = buildRequest();
            upstream = recovered.upstream;
            recoverApplied = true;
          } else {
            upstreamRequest = recoverContext.request;
            upstream = recoverContext.response;
          }
        }

        const latency = Date.now() - startTime;
        const contentType = upstream.headers.get('content-type') || 'application/json';
        const decision = decideOriginalResponse({ selected, downstreamPath, upstreamPath: upstreamRequest.path, upstream, shape: 'json' });
        const original = decision.mode === 'original' ? decision : undefined;
        const text = await readRuntimeResponseText(upstream, { preserveUtf8: !!original, strict: !!original });
        let payload: unknown = text;
        try {
          payload = JSON.parse(original ? text.replace(/^\uFEFF/, '') : text);
        } catch {
          payload = text;
        }
        await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
          attemptIndex: retryCount,
          endpoint: upstreamRequest.endpoint,
          requestPath: upstreamRequest.path,
          targetUrl: `${target.baseUrl}${upstreamRequest.path}`,
          runtimeExecutor: upstreamRequest.runtime.executor,
          requestHeaders: upstreamRequest.headers,
          requestBody: upstreamRequest.body,
          responseStatus: upstream.status,
          responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
          responseBody: payload,
          rawErrorText: upstream.ok ? null : text,
          recoverApplied,
          downgradeDecision: false,
          downgradeReason: null,
          memoryWrite: responseDebugDecision(decision),
        });
        const invalid = original && originalJsonFailure(payload);
        if (invalid) throw new SiteApiEndpointRequestError(invalid.reason, { status: invalid.status });
        if (!upstream.ok) {
          const errText = typeof payload === 'string' ? payload : JSON.stringify(payload);
          throw new SiteApiEndpointRequestError(errText || 'unknown error', {
            status: upstream.status,
            rawErrText: typeof payload === 'string' ? payload : text,
            attemptTimedOut: getObservedResponseMeta(upstream)?.timedOutBeforeFirstByte,
          });
        }
        return {
          upstream,
          upstreamRequest,
          contentType,
          payload,
          text, original,
          latency,
        };
      });

      const {
        upstream,
        upstreamRequest,
        contentType,
        payload,
        text, original,
        latency,
      } = countTokensResult;

      await runProxyBestEffort('chat', 'record channel success', () =>
        tokenRouter.recordSuccess(selected.channel.id, latency, 0, modelName, selected.account.id, selected.sourceSnapshot));
      recordDownstreamCostUsage(request, 0);
      await failureToolkit.log({
        selected,
        modelRequested: requestedModel,
        status: 'success',
        httpStatus: upstream.status,
        latencyMs: latency,
        errorMessage: null,
        retryCount,
        upstreamPath: upstreamRequest.path,
      });
      bindSurfaceStickyChannel({
        stickySessionKey,
        selected,
      });
      await finalizeDebugSuccess(
        upstream.status,
        upstreamRequest.path,
        buildSurfaceProxyDebugResponseHeaders(upstream),
        payload,
      );
      if (original) return sendOriginalJson(reply, upstream, original, text);
      return reply.code(upstream.status).type(contentType).send(payload);
    } catch (error: any) {
      clearSurfaceStickyChannel({
        stickySessionKey,
        selected,
      });
      const endpointFailureStatus = typeof error?.status === 'number' ? error.status : null;
      if (error?.siteConcurrencyTimeout === true) {
        const failure = getSurfaceRequestFailure(error);
        await failureToolkit.log({
          selected,
          modelRequested: requestedModel,
          status: 'failed',
          httpStatus: failure.status,
          isStream: false,
          latencyMs: Date.now() - startTime,
          errorMessage: failure.message,
          retryCount,
        });
        if (canRetryChannelSelection(retryCount, forcedChannelId)) {
          retryCount += 1;
          continue;
        }
        const payload = { error: { message: failure.message, type: 'server_error' as const } };
        await finalizeDebugFailure(failure.status, payload, null);
        return reply.code(failure.status).send(payload);
      }
      const isSiteApiEndpointFailure = (
        error instanceof SiteApiEndpointRequestError
        || error?.name === 'SiteApiEndpointRequestError'
        || error?.siteApiEndpointUpstreamFailure === true
        || error?.serviceTierBlocked === true
        || (endpointFailureStatus !== null && endpointFailureStatus >= 500)
      );
      if (error?.serviceTierBlocked === true) {
        let payload: unknown = null;
        try {
          payload = JSON.parse(error.rawErrText || '');
        } catch {
          payload = {
            error: {
              message: errorMessage(error, 'service_tier is blocked by policy'),
              type: 'invalid_request_error',
            },
          };
        }
        await finalizeDebugFailure(endpointFailureStatus || 400, payload, null);
        return reply.code(endpointFailureStatus || 400).send(payload);
      }
      if (isSiteApiEndpointFailure) {
        const message = errorMessage(error, 'unknown error');
        const failureOutcome = await failureToolkit.handleUpstreamFailure({
          selected,
          requestedModel,
          modelName,
          status: endpointFailureStatus || 502,
          errText: message,
          rawErrText: error.rawErrText || message,
          attemptTimedOut: getSurfaceRequestFailure(error).attemptTimedOut,
          isStream: false,
          latencyMs: Date.now() - startTime,
          retryCount,
        });
        const terminalFailureOutcome = failureOutcome.action === 'retry'
          ? (canRetryChannelSelection(retryCount, forcedChannelId)
            ? null
            : finalizeRetryAsUpstreamFailure(endpointFailureStatus || 502, message))
          : failureOutcome;
        if (!terminalFailureOutcome) {
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(terminalFailureOutcome.status, terminalFailureOutcome.payload, null);
        return reply.code(terminalFailureOutcome.status).send(terminalFailureOutcome.payload);
      }
      const message = errorMessage(error, 'network failure');
      const failureOutcome = await failureToolkit.handleExecutionError({
        selected,
        requestedModel,
        modelName,
        errorMessage: message,
        isStream: false,
        latencyMs: Date.now() - startTime,
        retryCount,
      });
      const terminalFailureOutcome = failureOutcome.action === 'retry'
        ? (canRetryChannelSelection(retryCount, forcedChannelId)
          ? null
          : finalizeRetryAsExecutionFailure(message))
        : failureOutcome;
      if (!terminalFailureOutcome) {
        retryCount += 1;
        continue;
      }
      await finalizeDebugFailure(terminalFailureOutcome.status, terminalFailureOutcome.payload, null);
      return reply.code(terminalFailureOutcome.status).send(terminalFailureOutcome.payload);
    } finally {
      channelLease.release();
    }
  }
}
