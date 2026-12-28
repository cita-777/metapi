import { decideOriginalResponse, originalJsonFailure, responseDebugDecision, sendOriginalJson } from '../originalResponse.js';
import { handleOriginalConversationStream } from './originalResponseStream.js';
import { prepareOriginalRequest } from '../originalRequest.js';
import { getCurrentRequestLifecycle } from '../logicalRequestLifecycle.js';
import { createSurfaceStreamWriter } from './surfaceStreamWriter.js';
import { asTrimmedString, isNonNullObject } from '../../shared/values.js';
import { withoutConnectionHeaders } from '../../shared/headers.js';
import { hasExplicitInclude, normalizeIncludeEntries } from '../../transformers/canonical/reasoning.js';
import { isDeepStrictEqual, TextDecoder } from 'node:util';
import { errorMessage } from '../../shared/errors.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { config } from '../../config.js';
import { reportProxyAllFailed } from '../../services/alertService.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { openAiResponsesTransformer } from '../../transformers/openai/responses/index.js';
import { applyResponsesStorePolicy } from '../../transformers/openai/responses/codexCompatibility.js';
import {
  extractResponsesTerminalResponseId,
  isResponsesPreviousResponseNotFoundError,
  stripResponsesPreviousResponseId,
} from '../../transformers/openai/responses/continuation.js';
import { buildUpstreamEndpointRequest } from '../../services/upstreamRequestBuilder.js';
import { resolveUpstreamEndpointCandidates } from '../../services/upstreamEndpointDerivation.js';
import { type UpstreamEndpoint } from '../orchestration/upstreamRequest.js';
import {
  getUpstreamEndpointRuntimeStateSnapshot,
  recordUpstreamEndpointFailure,
  recordUpstreamEndpointSuccess,
} from '../../services/upstreamEndpointRuntimeMemory.js';
import { ensureModelAllowedForDownstreamKey, getDownstreamRoutingPolicy, recordDownstreamCostUsage } from '../../services/downstreamPolicyService.js';
import { createEndpointRecovery, executeEndpointFlow, type BuiltEndpointRequest } from '../orchestration/endpointFlow.js';
import { finalResponseFailure } from '../../transformers/shared/protocolLifecycle.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import { getProxyAuthContext, getProxyResourceOwner } from '../../middleware/auth.js';
import { normalizeInputFileBlock } from '../../transformers/shared/inputFile.js';
import { promoteRequiredEndpointCandidateAfterProtocolError } from '../../transformers/shared/endpointCompatibility.js';
import {
  ProxyInputFileResolutionError,
  resolveResponsesBodyInputFiles,
} from '../../services/proxyInputFileResolver.js';
import { getOauthInfoFromAccount } from '../../services/oauth/oauthAccount.js';
import {
  collectResponsesFinalPayloadFromSse,
  collectResponsesFinalPayloadFromSseText,
  createSingleChunkStreamReader,
  looksLikeResponsesSseText,
} from '../runtime/responsesSseFinal.js';
import { isCodexResponsesSurface } from '../cliProfiles/codexProfile.js';
import { getObservedResponseMeta } from '../firstByteTimeout.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../executors/types.js';
import { runCodexHttpSessionTask } from '../runtime/codexHttpSessionQueue.js';
import {
  buildCodexSessionResponseStoreKey,
  clearCodexSessionResponseId,
  prepareCodexSessionResponseCleanup,
  rememberCodexSessionResponseId,
} from '../runtime/codexSessionResponseStore.js';
import {
  summarizeConversationFileInputsInOpenAiBody,
  summarizeConversationFileInputsInResponsesBody,
} from '../capabilities/conversationFileCapabilities.js';
import {
  ensureCompactResponsesJsonAcceptHeader,
  sanitizeCompactResponsesRequestBody,
  shouldForceResponsesUpstreamStream,
  shouldFallbackCompactResponsesToResponses,
} from '../capabilities/responsesCompact.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import { validateExternalResponsesHttpRequest } from '../responsesPreflight.js';
import { applyOpenAiServiceTierPolicy } from '../serviceTierPolicy.js';
import {
  prepareResponsesContinuation, PreviousResponseNotFoundError, responsesRecoveryInput, websocketInputIfIdLost,
} from '../responsesContinuation.js';
import { maybeHandleWebSearchOnlySimulation } from '../webSearchSimulation.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { shouldAbortSameSiteEndpointFallback } from '../../services/proxyRetryPolicy.js';
import {
  acquireSurfaceChannelLease,
  bindSurfaceStickyChannel,
  buildSurfaceConcurrencyBusyMessage,
  finalizeRetryAsExecutionFailure,
  finalizeRetryAsUpstreamFailure,
  getExpectedChatChoices,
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
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import {
  buildForcedChannelUnavailableMessage,
  withConversationProtocol,
  canRetryChannelSelection,
  getTesterForcedChannelId,
} from '../channelSelection.js';

function getCodexSessionHeaderValue(headers: Record<string, unknown>): string {
  const normalizedEntries = Object.entries(headers).map(([rawKey, rawValue]) => [
    rawKey.trim().toLowerCase(),
    String(rawValue || '').trim(),
  ] as const);
  for (const preferredKey of ['session_id', 'session-id', 'conversation_id', 'conversation-id']) {
    const match = normalizedEntries.find(([normalizedKey, normalizedValue]) => (
      normalizedKey === preferredKey && normalizedValue
    ));
    if (match) {
      return match[1];
    }
  }
  return '';
}
function isResponsesWebsocketTransportRequest(headers: Record<string, unknown>): boolean {
  return Object.entries(headers)
    .some(([rawKey, rawValue]) => rawKey.trim().toLowerCase() === 'x-metapi-responses-websocket-transport'
      && String(rawValue).trim() === '1');
}

function hasResponsesReasoningRequest(value: unknown): boolean {
  if (!isNonNullObject(value)) return false;
  const relevantKeys = ['effort', 'budget_tokens', 'budgetTokens', 'max_tokens', 'maxTokens', 'summary'];
  return relevantKeys.some((key) => {
    const entry = value[key];
    if (typeof entry === 'string') return entry.trim().length > 0;
    return entry !== undefined && entry !== null;
  });
}

function carriesResponsesReasoningContinuity(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some((item) => carriesResponsesReasoningContinuity(item));
  }
  if (!isNonNullObject(value)) return false;

  const type = typeof value.type === 'string' ? value.type.trim().toLowerCase() : '';
  if (type === 'reasoning') {
    if (typeof value.encrypted_content === 'string' && value.encrypted_content.trim()) {
      return true;
    }
    if (Array.isArray(value.summary) && value.summary.length > 0) {
      return true;
    }
  }

  if (typeof value.reasoning_signature === 'string' && value.reasoning_signature.trim()) {
    return true;
  }

  return carriesResponsesReasoningContinuity(value.input)
    || carriesResponsesReasoningContinuity(value.content);
}

function wantsNativeResponsesReasoning(body: unknown): boolean {
  if (!isNonNullObject(body)) return false;
  const include = normalizeIncludeEntries(body.include);
  if (include.some((item) => item.toLowerCase() === 'reasoning.encrypted_content')) {
    return true;
  }
  if (carriesResponsesReasoningContinuity(body.input)) {
    return true;
  }
  if (hasExplicitInclude(body)) {
    return false;
  }
  return hasResponsesReasoningRequest(body.reasoning);
}

function carriesResponsesFileUrlInput(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some((item) => carriesResponsesFileUrlInput(item));
  }
  if (!isNonNullObject(value)) return false;

  const normalizedFile = normalizeInputFileBlock(value);
  if (normalizedFile?.fileUrl) return true;

  return Object.values(value).some((entry) => carriesResponsesFileUrlInput(entry));
}

function shouldRefreshOauthResponsesRequest(input: {
  oauthProvider?: string;
  status: number;
  response: { headers: { get(name: string): string | null } };
  rawErrText: string;
}): boolean {
  if (input.status === 401) return true;
  if (input.status !== 403 || input.oauthProvider !== 'codex') return false;
  const authenticate = input.response.headers.get('www-authenticate') || '';
  const combined = `${authenticate}\n${input.rawErrText}`;
  return /\b(invalid_token|expired_token|expired|invalid|unauthorized|account mismatch|authentication)\b/i.test(combined);
}

type UsageSummary = ReturnType<typeof parseProxyUsage>;

export async function handleOpenAiResponsesSurfaceRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  downstreamPath: '/v1/responses' | '/v1/responses/compact',
) {
    const requestStartedAtMs = Date.now();
    const downstreamHeaders = withoutConnectionHeaders(request.headers);
    const body = request.body as Record<string, unknown>;
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body,
    });
    const defaultEncryptedReasoningInclude = isCodexResponsesSurface(
      request.headers as Record<string, unknown>,
    );
    const websocketTransportRequest = isResponsesWebsocketTransportRequest(request.headers);
    if (!websocketTransportRequest) {
      const preflight = validateExternalResponsesHttpRequest(body, {
        allowContinuationToolOutput: defaultEncryptedReasoningInclude,
      });
      if (!preflight.ok) {
        return reply.code(preflight.statusCode).send(preflight.payload);
      }
    }
    const parsedRequestEnvelope = openAiResponsesTransformer.transformRequest(body, {
      defaultEncryptedReasoningInclude,
    });
    if (parsedRequestEnvelope.error) {
      return reply.code(parsedRequestEnvelope.error.statusCode).send(parsedRequestEnvelope.error.payload);
    }
    const requestEnvelope = parsedRequestEnvelope.value!;
    const requestedModel = requestEnvelope.model;
    const isStream = requestEnvelope.stream;
    const isCompactRequest = downstreamPath === '/v1/responses/compact';
    if (isCompactRequest && isStream) {
      return reply.code(400).send({
        error: {
          message: 'stream is not supported on /v1/responses/compact',
          type: 'invalid_request_error',
        },
      });
    }
    if (!isCompactRequest) {
      const handledSearch = await maybeHandleWebSearchOnlySimulation({
        app: request.server,
        request,
        reply,
        downstreamFormat: 'responses',
        body: requestEnvelope.parsed.normalizedBody,
      });
      if (handledSearch) return;
    }
    if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;
    const downstreamPolicy = withConversationProtocol(getDownstreamRoutingPolicy(request), 'responses');
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    const maxRetries = getProxyMaxChannelRetries();
    const failureToolkit = createSurfaceFailureToolkit({
      downstreamResponse: reply.raw,
      warningScope: 'responses',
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
    const websocketFallback = getCurrentRequestLifecycle()?.websocketFallback;
    const debugTrace = await startSurfaceProxyDebugTrace({
      downstreamPath,
      clientKind: clientContext.clientKind,
      sessionId: clientContext.sessionId || null,
      traceHint: clientContext.traceHint || null,
      requestedModel,
      downstreamApiKeyId,
      // 回退时注入的凭据仅用于继承本轮身份，不写入调试记录。
      requestHeaders: websocketTransportRequest ? { ...request.headers, authorization: undefined } : request.headers,
      // 内部 HTTP 的正文可能已经拼入了本连接的历史，只记录客户端这次提交的内容。
      requestBody: websocketFallback?.clientBody ?? request.body,
    });
    const { finalizeDebugFailure, finalizeDebugSuccess } = createSurfaceDebugFinalizers(debugTrace);
    const rejectContinuation = async (error: PreviousResponseNotFoundError) => {
      // 未收到可结算的上游响应时，由外层 WebSocket 记录本轮失败。
      await finalizeDebugFailure(400, error.payload);
      return reply.code(400).send(error.payload);
    };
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
      failureToolkit.dispatchTrace.selectChannel(selected);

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
          warningScope: 'responses',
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
      const isCodexSite = selected.site.platform.trim().toLowerCase() === 'codex';
      const codexSessionId = isCodexSite
        ? getCodexSessionHeaderValue(downstreamHeaders)
        : '';
      const codexSessionStoreKey = (
        isCodexSite
        && codexSessionId
      )
        ? buildCodexSessionResponseStoreKey({
          sessionId: codexSessionId,
          siteId: selected.site.id,
          accountId: selected.account.id,
          channelId: selected.channel.id,
        })
        : '';
      // WebSocket 升级失败后，内部 HTTP 可能在首发或重试时改选其他账号。
      let websocketTurn;
      try {
        websocketTurn = websocketFallback?.selectChannel(selected);
      } catch (error) {
        if (error instanceof PreviousResponseNotFoundError) return rejectContinuation(error);
        throw error;
      }
      const requestBody = websocketTurn
        ? openAiResponsesTransformer.inbound.sanitizeProxyBody(websocketTurn.request, requestedModel, isStream, { defaultEncryptedReasoningInclude })
        : requestEnvelope.parsed.normalizedBody;
      const owner = getProxyResourceOwner(request);
      let normalizedResponsesBody: Record<string, unknown> = {
        ...requestBody,
        // 入站转换已去除空白，策略需要与客户端提交的值比较。
        service_tier: body.service_tier,
        model: modelName,
        stream: isStream,
      };
      const serviceTierPolicy = applyOpenAiServiceTierPolicy({
        body: normalizedResponsesBody,
        context: {
          requestedModel,
          actualModel: modelName,
          sitePlatform: selected.site.platform,
          accountType: oauth?.planType,
        },
        rules: config.openAiServiceTierRules,
      });
      if (!serviceTierPolicy.ok) {
        await finalizeDebugFailure(serviceTierPolicy.statusCode, serviceTierPolicy.payload, null);
        return reply.code(serviceTierPolicy.statusCode).send(serviceTierPolicy.payload);
      }
      normalizedResponsesBody = serviceTierPolicy.body;
      // 只在原文上检查平台固定要求。这两项处理在无需改动时都会返回原对象。
      const platformRequiresProcessing = selected.site.preserveOriginalContent && (isCompactRequest
        ? sanitizeCompactResponsesRequestBody(body, { sitePlatform: selected.site.platform })
        : applyResponsesStorePolicy(body, selected.site.platform)) !== body;
      if (body.generate === false) {
        normalizedResponsesBody.generate = false;
      }
      const beforeFiles = normalizedResponsesBody;
      const rejectInputFile = async (error: ProxyInputFileResolutionError) => {
        await failureToolkit.log({
          selected, modelRequested: requestedModel, status: 'failed', httpStatus: error.statusCode, isStream,
          latencyMs: Date.now() - requestStartedAtMs, errorMessage: error.message, retryCount, usageSource: 'unknown',
        });
        await finalizeDebugFailure(error.statusCode, error.payload);
        return reply.code(error.statusCode).send(error.payload);
      };
      if (owner) {
        try {
          normalizedResponsesBody = await resolveResponsesBodyInputFiles(normalizedResponsesBody, owner);
        } catch (error) {
          if (error instanceof ProxyInputFileResolutionError) return rejectInputFile(error);
          throw error;
        }
      }
      const toOpenAiBody = (responsesBody: Record<string, unknown>) => openAiResponsesTransformer.inbound.toOpenAiBody(
        responsesBody,
        modelName,
        isStream,
        { defaultEncryptedReasoningInclude },
      );
      let openAiBody = toOpenAiBody(normalizedResponsesBody);
      const conversationFileSummary = summarizeConversationFileInputsInOpenAiBody(openAiBody);
      const hasNonImageFileInput = conversationFileSummary.hasDocument;
      const prefersNativeResponsesReasoning = wantsNativeResponsesReasoning(normalizedResponsesBody);
      const responsesConversationFileSummary = summarizeConversationFileInputsInResponsesBody(normalizedResponsesBody);
      const requiresNativeResponsesFileUrl = responsesConversationFileSummary.hasRemoteDocumentUrl
        || carriesResponsesFileUrlInput(normalizedResponsesBody.input);
      let endpointCandidates: UpstreamEndpoint[] = isCompactRequest
        ? await resolveUpstreamEndpointCandidates(
          {
            site: selected.site,
            account: selected.account,
          },
          modelName,
          'responses',
          requestedModel,
          {
            hasNonImageFileInput,
            conversationFileSummary,
            wantsNativeResponsesReasoning: prefersNativeResponsesReasoning,
          },
          {
            requestKind: 'responses-compact',
            requiresNativeResponsesFileUrl,
            protocolRouting: downstreamPolicy.protocolRouting,
            protocolSupport: selected.protocolSupport,
          },
        )
        : await resolveUpstreamEndpointCandidates(
          {
            site: selected.site,
            account: selected.account,
          },
          modelName,
          'responses',
          requestedModel,
          {
            hasNonImageFileInput,
            conversationFileSummary,
            wantsNativeResponsesReasoning: prefersNativeResponsesReasoning,
          },
          {
            requiresNativeResponsesFileUrl,
            protocolRouting: downstreamPolicy.protocolRouting,
            protocolSupport: selected.protocolSupport,
          },
        );
      // 重连首轮要等 HTTP 选定实际账号后才能查缓存。缓存没有对应的本地历史，也必须保留 ID。
      let requiredPreviousId = websocketTurn?.requiredPreviousId;
      if (websocketTurn?.first && codexSessionStoreKey && !requiredPreviousId) {
        normalizedResponsesBody = prepareResponsesContinuation(normalizedResponsesBody, codexSessionStoreKey, websocketTurn);
        requiredPreviousId = asTrimmedString(normalizedResponsesBody.previous_response_id);
      }
      // Chat 和 Messages 无法按响应 ID 找回前文，不能把本轮增量当成完整请求发送。
      if (requiredPreviousId) {
        if (!endpointCandidates.includes('responses')) return rejectContinuation(new PreviousResponseNotFoundError());
        endpointCandidates = ['responses'];
      }
      const endpointRuntimeContext = {
        accountId: selected.account.id,
        identityRevision: selected.sourceSnapshot?.accountIdentityRevision ?? selected.account.identityRevision,
        siteId: selected.site.id,
        modelName,
        downstreamFormat: 'responses' as const,
        requestedModelHint: requestedModel,
        requestCapabilities: {
          hasNonImageFileInput,
          conversationFileSummary,
          wantsNativeResponsesReasoning: prefersNativeResponsesReasoning,
        },
      };
      await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
        endpointCandidates,
        endpointRuntimeState: getUpstreamEndpointRuntimeStateSnapshot(endpointRuntimeContext),
        decisionSummary: {
          retryCount,
          downstreamFormat: 'responses',
          stickySessionKey,
          stickyPreferredChannelId,
          oauthProvider: oauth?.provider || null,
          isCodexSite,
          requiresNativeResponsesFileUrl,
          isCompactRequest,
        },
      });
      let sentPreviousId = '';
      let expectedChoices = 1;
      const onUnconfirmed = isStream && codexSessionStoreKey && !websocketTransportRequest && selected.site.preserveOriginalContent
        ? prepareCodexSessionResponseCleanup(codexSessionStoreKey) : undefined;
      let restoredHistory = websocketTurn?.rebuilt ?? false;
      let restoredResponsesBody: Record<string, unknown> | undefined;
      const responseDecision = (upstream: Parameters<typeof decideOriginalResponse>[0]['upstream'], upstreamPath: string) =>
        decideOriginalResponse({ selected, downstreamPath, upstreamPath, upstream, shape: isStream ? 'sse' : 'json', session: websocketTransportRequest });
      const executeEndpointResultForSiteApiBaseUrl = async (siteApiBaseUrl: string) => {
        const forceResponsesUpstreamStream = shouldForceResponsesUpstreamStream({
          sitePlatform: selected.site.platform,
          isCompactRequest,
        });
        const buildEndpointRequest = (endpoint: UpstreamEndpoint) => {
          const upstreamStream = isStream || (forceResponsesUpstreamStream && endpoint === 'responses');
          const responsesOriginalBody = endpoint === 'responses' && codexSessionStoreKey && !websocketTurn
            ? prepareResponsesContinuation(normalizedResponsesBody, codexSessionStoreKey)
            : normalizedResponsesBody;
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
            openaiBody: openAiBody,
            downstreamFormat: 'responses',
            responsesOriginalBody,
            downstreamHeaders,
            providerHeaders: buildSurfaceProviderHeaders(selected.account, downstreamHeaders),
            codexExplicitSessionId: codexSessionId || null,
          });
          const upstreamPath = (
            isCompactRequest && endpoint === 'responses'
              ? `${endpointRequest.path}/compact`
              : endpointRequest.path
          );
          const requestBody = (
            isCompactRequest && endpoint === 'responses'
              ? sanitizeCompactResponsesRequestBody(endpointRequest.body as Record<string, unknown>, {
                sitePlatform: selected.site.platform,
              })
              : endpointRequest.body as Record<string, unknown>
          );
          const requestHeaders = (
            isCompactRequest && endpoint === 'responses'
              ? ensureCompactResponsesJsonAcceptHeader(endpointRequest.headers, {
                sitePlatform: selected.site.platform,
              })
              : endpointRequest.headers
          );
          return {
            endpoint,
            path: upstreamPath,
            headers: requestHeaders,
            body: requestBody,
            runtime: endpointRequest.runtime,
          };
        };
        const baseDispatchRequest = createSurfaceDispatchRequest({
          dispatchTrace: failureToolkit.dispatchTrace,
          site: selected.site,
          siteUrl: siteApiBaseUrl,
          accountExtraConfig: selected.account.extraConfig,
        });
        const rebuildBody = async (endpoint: UpstreamEndpoint, fullInput: unknown[]) => {
          const fullBody = {
            ...stripResponsesPreviousResponseId(beforeFiles).body,
            input: openAiResponsesTransformer.inbound.normalizeInput(fullInput),
          };
          normalizedResponsesBody = owner ? await resolveResponsesBodyInputFiles(fullBody, owner).catch((error: unknown) => {
            if (!(error instanceof ProxyInputFileResolutionError)) throw error;
            // 本地文件缺失与上游地址无关，跳过端点健康记录和轮换。
            throw new SiteApiEndpointRequestError(error.message, {
              status: error.statusCode, addressIndependent: true, cause: error,
            });
          }) : fullBody;
          // Chat 和 Messages 也要从完整输入重新转换。后续回退沿用这份历史，调试记录不保存正文。
          openAiBody = toOpenAiBody(normalizedResponsesBody);
          restoredHistory = true;
          const rebuilt = stripResponsesPreviousResponseId(buildEndpointRequest(endpoint).body).body;
          if (endpoint === 'responses') restoredResponsesBody = rebuilt;
          return rebuilt;
        };
        const dispatchRequest = async (
          endpointRequest: BuiltEndpointRequest,
          targetUrl?: string,
          signal?: AbortSignal,
        ) => {
          // 兼容候选可能在重建前已生成，不能再次发出旧的增量。
          if (restoredResponsesBody && endpointRequest.endpoint === 'responses' && endpointRequest.retryReason === 'body') {
            endpointRequest.body = {
              ...stripResponsesPreviousResponseId(endpointRequest.body).body, input: restoredResponsesBody.input,
            };
          } else if (websocketTurn && !restoredHistory) {
            const responsesBody = endpointRequest.endpoint === 'responses' ? endpointRequest.body : undefined;
            const fullInput = websocketInputIfIdLost(websocketTurn, responsesBody, requiredPreviousId);
            if (fullInput) endpointRequest.body = await rebuildBody(endpointRequest.endpoint, fullInput);
          }
          sentPreviousId = asTrimmedString(endpointRequest.body.previous_response_id);
          websocketFallback?.onDispatch(endpointRequest.body);
          if (!isCodexSite || !endpointRequest.path.startsWith('/responses')) {
            return baseDispatchRequest(endpointRequest, targetUrl, signal);
          }
          const sessionId = getCodexSessionHeaderValue(endpointRequest.headers);
          return runCodexHttpSessionTask(
            codexSessionStoreKey || sessionId,
            () => baseDispatchRequest(endpointRequest, targetUrl, signal),
            signal,
          );
        };
        const endpointStrategy = openAiResponsesTransformer.compatibility.createEndpointStrategy({
          isStream: isStream || forceResponsesUpstreamStream,
          requiresNativeResponsesFileUrl,
          sitePlatform: selected.site.platform,
        });
        const tryRecover = createEndpointRecovery(dispatchRequest, async (ctx, dispatchRetry, sent) => {
          // compact 已清除 stream。常规兼容候选可能补回该字段，先试一次清理后的请求。
          if (
            isCompactRequest
            && (sent.requestBody === 'original' || sent.requestBody === 'model')
            && openAiResponsesTransformer.compatibility.shouldRetry({
              endpoint: ctx.request.endpoint,
              status: ctx.response.status,
              rawErrText: ctx.rawErrText,
              body: ctx.request.body,
            })
            && !isDeepStrictEqual(sent.body, ctx.request.body)
          ) {
            const retry = { ...ctx.request, retryReason: 'body' as const };
            const response = await dispatchRetry(retry, ctx.targetUrl);
            if (response.ok) {
              return { upstream: response, upstreamPath: retry.path, request: retry, targetUrl: ctx.targetUrl };
            }
            ctx.request = retry;
            ctx.response = response;
            ctx.rawErrText = await readRuntimeResponseText(response);
          }
          if (oauth && shouldRefreshOauthResponsesRequest({
            oauthProvider: oauth.provider,
            status: ctx.response.status,
            response: ctx.response,
            rawErrText: ctx.rawErrText,
          })) {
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
          if (
            ctx.request.endpoint === 'responses'
            && isResponsesPreviousResponseNotFoundError({
              rawErrText: ctx.rawErrText,
            })
          ) {
            if (codexSessionStoreKey) clearCodexSessionResponseId(codexSessionStoreKey, sentPreviousId);
            const hasPreviousId = Object.hasOwn(ctx.request.body, 'previous_response_id');
            const fullInput = websocketTurn
              ? responsesRecoveryInput(ctx.request.body, websocketTurn)
              : undefined;
            if (hasPreviousId) {
              // 缓存续接已被上游拒绝，且上面已核实本轮工具结果能独立重发。
              if (websocketTurn?.first) {
                requiredPreviousId = undefined;
                normalizedResponsesBody = stripResponsesPreviousResponseId(normalizedResponsesBody).body;
              }
              const recoveredRequest = {
                ...ctx.request,
                retryReason: 'previous_response' as const,
                body: fullInput ? await rebuildBody('responses', fullInput) : stripResponsesPreviousResponseId(ctx.request.body).body,
              };
              const recoveredResponse = await dispatchRetry(recoveredRequest, ctx.targetUrl);
              if (recoveredResponse.ok) {
                return {
                  upstream: recoveredResponse,
                  upstreamPath: recoveredRequest.path,
                  request: recoveredRequest,
                  targetUrl: ctx.targetUrl,
                };
              }
              ctx.request = recoveredRequest;
              ctx.response = recoveredResponse;
              ctx.rawErrText = await readRuntimeResponseText(recoveredResponse).catch(() => 'unknown error');
              if (websocketFallback && isResponsesPreviousResponseNotFoundError({ rawErrText: ctx.rawErrText })) {
                throw new PreviousResponseNotFoundError();
              }
            }
          }
          const compactFallbackEnabled = config.responsesCompactFallbackToResponsesEnabled;
          if (
            isCompactRequest
            && compactFallbackEnabled
            && ctx.request.endpoint === 'responses'
            && ctx.request.path.endsWith('/responses/compact')
            && shouldFallbackCompactResponsesToResponses({
              status: ctx.response.status,
              rawErrText: ctx.rawErrText,
              requestPath: ctx.request.path,
            })
          ) {
            const recoveredUpstreamStream = shouldForceResponsesUpstreamStream({
              sitePlatform: selected.site.platform,
              isCompactRequest: false,
            });
            const recoveredHeaders = { ...ctx.request.headers } as Record<string, string>;
            delete (recoveredHeaders as Record<string, unknown>).Accept;
            if (recoveredUpstreamStream) {
              recoveredHeaders.accept = 'text/event-stream';
            }
            const recoveredBody = { ...ctx.request.body };
            if (recoveredUpstreamStream) recoveredBody.stream = true;
            const recoveredRequest = {
              ...ctx.request,
              path: ctx.request.path.replace(/\/compact$/, ''),
              headers: recoveredHeaders,
              retryReason: 'compact' as const,
              body: applyResponsesStorePolicy(recoveredBody, selected.site.platform),
            };
            const recoveredResponse = await dispatchRetry(recoveredRequest);
            if (recoveredResponse.ok) {
              return {
                upstream: recoveredResponse,
                upstreamPath: recoveredRequest.path,
                request: recoveredRequest,
              };
            }
            ctx.request = recoveredRequest;
            ctx.response = recoveredResponse;
            ctx.rawErrText = await readRuntimeResponseText(recoveredResponse).catch(() => 'unknown error');
          }
          return endpointStrategy.tryRecover(ctx, dispatchRetry);
        });

        const debugAttemptBase = reserveSurfaceProxyDebugAttemptBase(debugTrace, endpointCandidates.length);
        return executeEndpointFlow({
          siteUrl: siteApiBaseUrl,
          disableCrossProtocolFallback: isCompactRequest || config.disableCrossProtocolFallback,
          firstByteTimeoutMs: Math.max(0, Math.trunc(config.proxyFirstByteTimeoutSec * 1000)),
          endpointCandidates,
          buildRequest: (endpoint) => buildEndpointRequest(endpoint),
          prepareRequest: (built) => prepareOriginalRequest(built, {
            request, downstreamPath, requestedModel, model: modelName, selected,
            session: websocketTransportRequest || (!!codexSessionStoreKey && !!built.body.previous_response_id
              && built.body.previous_response_id !== normalizedResponsesBody.previous_response_id),
            streamChanged: built.runtime?.stream !== isStream,
            files: selected.site.preserveOriginalContent && !isDeepStrictEqual(beforeFiles, normalizedResponsesBody),
            policy: serviceTierPolicy.requiresProcessedBody || platformRequiresProcessing,
          }),
          dispatchRequest,
          tryRecover,
          shouldAbortRemainingEndpoints: (ctx) => shouldAbortSameSiteEndpointFallback(
            ctx.response.status,
            ctx.rawErrText || ctx.errText,
          ),
          onAttemptFailure: async (ctx) => {
            const memoryWrite = isCompactRequest
              ? null
              : recordUpstreamEndpointFailure({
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
              requestBody: restoredHistory ? null : ctx.request.body,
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
            expectedChoices = getExpectedChatChoices(ctx.request);
            const memoryWrite = isCompactRequest
              ? null
              : recordUpstreamEndpointSuccess({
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
              requestBody: restoredHistory ? null : ctx.request.body,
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
      // 繁忙只说明没排上队，不盖掉之前通道返回的真实错误。
      lastRetryFailure ??= {
        status: 503,
        payload: { error: { message: busyMessage, type: 'server_error' as const } },
        reason: busyMessage,
      };
      if (retryCount < maxRetries && canRetryChannelSelection(retryCount, forcedChannelId)) {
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
        const trackResponseId = (payload: unknown) => {
          // HTTP 200 也可能在终帧拒绝续接。流转换前记下错误，不能把失败帧的 ID 写回缓存。
          if (isNonNullObject(payload)
            && (payload.error || payload.type === 'error' || payload.type === 'response.failed' || payload.type === 'response.incomplete')
            && isResponsesPreviousResponseNotFoundError({ payload })) {
            if (websocketFallback) websocketFallback.previousResponseNotFound = true;
            if (codexSessionStoreKey) clearCodexSessionResponseId(codexSessionStoreKey, sentPreviousId);
          } else if (codexSessionStoreKey) {
            rememberCodexSessionResponseId(codexSessionStoreKey, payload);
          }
        };
        const firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;
        const decision = responseDecision(upstream, successfulUpstreamPath);
        if (isStream && decision.mode === 'original') {
          const retry = await handleOriginalConversationStream({
            request, reply, upstream, decision, selected, stickySessionKey, requestedModel, modelName, startTime,
            upstreamPath: successfulUpstreamPath, firstByteLatencyMs, retryCount, forcedChannelId, failureToolkit, debugTrace,
            onPayload: codexSessionStoreKey ? trackResponseId : undefined,
            onUnconfirmed,
          });
          if (!retry) return;
          lastRetryFailure = retry;
          retryCount += 1;
          continue;
        }
        const failureContext = {
          selected, requestedModel, modelName, retryCount, isStream, firstByteLatencyMs,
          requestStartedAtMs: startTime, upstreamPath: successfulUpstreamPath, upstreamHeaders: upstream.headers,
          recordDownstreamCost: (cost: number) => recordDownstreamCostUsage(request, cost),
        };
        const rejectMeteredContinuation = async (parsedUsage: UsageSummary, upstreamUsagePresent: boolean, latencyMs: number) => {
          const error = new PreviousResponseNotFoundError();
          await failureToolkit.recordStreamFailure({
            ...failureContext, parsedUsage, upstreamUsagePresent, latencyMs,
            errorMessage: error.message, httpStatus: 400, affectsChannelHealth: false,
          });
          if (websocketFallback) websocketFallback.continuationFailureLogged = true;
          return rejectContinuation(error);
        };
        const finalizeStreamSuccess = async (
          parsedUsage: UsageSummary,
          latency: number,
          streamDebugBody: unknown,
          upstreamUsagePresent: boolean,
        ) => {
          try {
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
              latencyMs: latency,
              retryCount,
              upstreamPath: successfulUpstreamPath,
              logSuccess: failureToolkit.log,
              recordDownstreamCost: (estimatedCost) => {
                recordDownstreamCostUsage(request, estimatedCost);
              },
              bestEffortMetrics: {
                errorLabel: '[responses] post-stream bookkeeping failed:',
              },
            });
          } catch (error) {
            console.error('[responses] post-stream success logging failed:', error);
          }
          await finalizeDebugSuccess(
            200,
            successfulUpstreamPath,
            buildSurfaceProxyDebugResponseHeaders(upstream),
            streamDebugBody,
          );
        };

        if (isStream) {
          const upstreamContentType = (upstream.headers.get('content-type') || '').toLowerCase();
          const startSseResponse = () => {
            reply.hijack();
            reply.raw.statusCode = 200;
            reply.raw.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
            reply.raw.setHeader('Cache-Control', 'no-cache, no-transform');
            reply.raw.setHeader('Connection', 'keep-alive');
            reply.raw.setHeader('X-Accel-Buffering', 'no');
          };

          let parsedUsage = parseProxyUsage(null);
          let upstreamUsagePresent = false;
          const recordStreamFailure = (message: string | null, latencyMs: number, runtimeFailureStatus?: number) => {
            const affectsChannelHealth = !websocketFallback?.previousResponseNotFound;
            if (affectsChannelHealth) clearSurfaceStickyChannel({ stickySessionKey, selected });
            return failureToolkit.recordStreamFailure({
              ...failureContext, parsedUsage, upstreamUsagePresent, latencyMs, runtimeFailureStatus,
              errorMessage: message, affectsChannelHealth, downstreamEnded: reply.raw.writableEnded,
            });
          };
          const writer = createSurfaceStreamWriter(reply.raw);
          let sawUpstreamPayload = false;
          let initialTerminal = false;
          const writeLines = (lines: string[]) => {
            if (initialTerminal) {
              // 仅返回终帧的上游仍遵守 WebSocket 的 created → terminal 合同。
              const { events } = openAiResponsesTransformer.pullSseEvents(lines.join(''));
              const terminal = events.find((event) => event.event === 'response.completed' || event.event === 'response.incomplete');
              if (terminal) {
                const payload = JSON.parse(terminal.data);
                const created = { ...payload.response, status: 'in_progress', output: [], output_text: '' };
                writer.write(`event: response.created\ndata: ${JSON.stringify({ type: 'response.created', response: created })}\n\n`);
                writer.write(`event: ${terminal.event}\ndata: ${terminal.data}\n\n`);
                initialTerminal = false;
                return;
              }
            }
            for (const line of lines) writer.write(line);
          };
          const streamSession = openAiResponsesTransformer.proxyStream.createSession({
            modelName,
            successfulUpstreamPath,
            expectedChoices,
            getUsage: () => upstreamUsagePresent ? parsedUsage : { ...parsedUsage, upstreamUsagePresent },
            onParsedPayload: (payload) => {
              if (payload && typeof payload === 'object') {
                if (websocketTurn) websocketTurn.upstreamResponseId ??= extractResponsesTerminalResponseId(payload);
                trackResponseId(payload);
                if (!sawUpstreamPayload && websocketTransportRequest && isNonNullObject(payload)) {
                  initialTerminal = payload.type === 'response.completed' || payload.type === 'response.incomplete';
                }
                sawUpstreamPayload = true;
                upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(payload);
                parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(payload));
              }
            },
            writeLines,
            writeRaw: writer.write,
          });
          if (!upstreamContentType.includes('text/event-stream')) {
            const rawText = await readRuntimeResponseText(upstream);
            if (looksLikeResponsesSseText(rawText)) {
              failureToolkit.dispatchTrace.markSse();
              startSseResponse();
              const streamResult = await streamSession.run(
                createSingleChunkStreamReader(rawText),
                reply.raw,
              ).catch((error) =>
                handleSurfaceStreamReadError(error, reply.raw.headersSent));
              const latency = Date.now() - startTime;
              if (streamResult.status === 'failed') {
                await recordStreamFailure(streamResult.errorMessage, latency);
                await finalizeDebugFailure(502, {
                  error: {
                    message: streamResult.errorMessage,
                    type: 'stream_error',
                  },
                }, successfulUpstreamPath);
                return;
	              }

	              await finalizeStreamSuccess(
                  parsedUsage,
                  latency,
                  debugTrace?.options.captureStreamChunks ? rawText : { stream: true, usage: parsedUsage },
                  upstreamUsagePresent,
                );
	              bindSurfaceStickyChannel({
	                stickySessionKey,
	                selected,
	              });
	              return;
	            }
            let upstreamData: unknown = rawText;
            try {
              upstreamData = JSON.parse(rawText);
            } catch {
              upstreamData = rawText;
            }
            trackResponseId(upstreamData);
            parsedUsage = parseProxyUsage(upstreamData);
            upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(upstreamData);
            const latency = Date.now() - startTime;
            if (websocketFallback?.previousResponseNotFound) {
              return rejectMeteredContinuation(parsedUsage, upstreamUsagePresent, latency);
            }
            const failure = detectProxyFailure({ rawText, usage: parsedUsage });
	            if (failure) {
	              clearSurfaceStickyChannel({
	                stickySessionKey,
	                selected,
	              });
	              const failureOutcome = await failureToolkit.handleDetectedFailure({
	                ...failureContext, failure, latencyMs: latency, parsedUsage, upstreamUsagePresent,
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

            startSseResponse();
            const streamResult = streamSession.consumeUpstreamFinalPayload(upstreamData, typeof upstreamData === 'string' ? upstreamData : '', reply.raw);
            if (streamResult.status === 'failed') {
              await recordStreamFailure(streamResult.errorMessage, latency, 502);
              await finalizeDebugFailure(502, {
                error: {
                  message: streamResult.errorMessage,
                  type: 'stream_error',
                },
              }, successfulUpstreamPath);
              return;
	            }

	            await finalizeStreamSuccess(
                parsedUsage,
                latency,
                debugTrace?.options.captureStreamChunks ? rawText : upstreamData,
                upstreamUsagePresent,
              );
	            bindSurfaceStickyChannel({
	              stickySessionKey,
	              selected,
	            });
	            return;
	          }

          startSseResponse();

          const baseReader = getRuntimeResponseReader(upstream);
          let rawText = '';
          const decoder = new TextDecoder();
          const reader = baseReader
            ? {
              async read() {
                await writer.waitForDrain();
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
          const streamResult = await streamSession.run(reader, reply.raw).catch((error) =>
            handleSurfaceStreamReadError(error, reply.raw.headersSent));
          rawText += decoder.decode();

          const latency = Date.now() - startTime;
          if (streamResult.status === 'failed') {
            await recordStreamFailure(streamResult.errorMessage, latency, 502);
            await finalizeDebugFailure(502, {
              error: {
                message: streamResult.errorMessage,
                type: 'stream_error',
              },
            }, successfulUpstreamPath);
            return;
          }

          // Once SSE has been hijacked and bytes may already be on the wire, we
          // must not attempt to convert stream failures into a fresh HTTP error
          // response or retry on another channel. Responses stream failures are
	          // handled in-band by the proxy stream session.

	          await finalizeStreamSuccess(
              parsedUsage,
              latency,
              debugTrace?.options.captureStreamChunks ? rawText : { stream: true, usage: parsedUsage },
              upstreamUsagePresent,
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
        if (
          upstreamContentType.includes('text/event-stream')
          && (
            successfulUpstreamPath.endsWith('/responses')
            || successfulUpstreamPath.endsWith('/responses/compact')
          )
        ) {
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
        trackResponseId(upstreamData);
        const latency = Date.now() - startTime;
        const parsedUsage = collected?.parsedUsage ?? parseProxyUsage(upstreamData);
        const upstreamUsagePresent = collected?.upstreamUsagePresent ?? hasProxyUsagePayload(upstreamData);
        if (websocketFallback?.previousResponseNotFound) {
          return rejectMeteredContinuation(parsedUsage, upstreamUsagePresent, latency);
        }
        const original = !collected && decision.mode === 'original' ? decision : undefined;
        const failure = collected?.failure ?? detectProxyFailure({ rawText, usage: parsedUsage })
          ?? (original ? originalJsonFailure(upstreamData) : finalResponseFailure(upstreamData));
	        if (failure) {
	          clearSurfaceStickyChannel({
	            stickySessionKey,
	            selected,
	          });
	          const failureOutcome = await failureToolkit.handleDetectedFailure({
	            ...failureContext, failure, latencyMs: latency, parsedUsage, upstreamUsagePresent,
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
        const downstreamData = original ? upstreamData : openAiResponsesTransformer.outbound.serializeFinal({
          upstreamPayload: upstreamData,
          normalized: openAiResponsesTransformer.transformFinalResponse(upstreamData, modelName),
          usage: { ...parsedUsage, upstreamUsagePresent },
          serializationMode: isCompactRequest ? 'compact' : 'response',
        });
        try {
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
              errorLabel: '[responses] post-response bookkeeping failed:',
            },
          });
	        } catch (error) {
	          console.error('[responses] post-response success logging failed:', error);
	        }
	        await finalizeDebugSuccess(
            upstream.status,
            successfulUpstreamPath,
            buildSurfaceProxyDebugResponseHeaders(upstream),
            downstreamData,
          );
	        bindSurfaceStickyChannel({
	          stickySessionKey,
	          selected,
	        });
	        return original ? sendOriginalJson(reply, upstream, original, rawText) : reply.send(downstreamData);
	      } catch (err: any) {
          if (err instanceof PreviousResponseNotFoundError) return rejectContinuation(err);
          if (err instanceof SiteApiEndpointRequestError && err.cause instanceof ProxyInputFileResolutionError) {
            return rejectInputFile(err.cause);
          }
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
            || (endpointFailureStatus !== null && endpointFailureStatus >= 500)
          );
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
              rawErrText: err?.rawErrText || message,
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
