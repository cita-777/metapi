import { TextDecoder } from 'node:util';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { config, resolveProxyStreamIdleTimeoutMs } from '../../config.js';
import { countAssistantTurns, resolveRequestContextRequirement } from '../../shared/requestContextEstimate.js';
import { reportProxyAllFailed } from '../../services/alertService.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { openAiResponsesTransformer } from '../../transformers/openai/responses/index.js';
import {isResponsesPreviousResponseNotFoundError, shouldInferResponsesPreviousResponseId, stripResponsesPreviousResponseId, withResponsesPreviousResponseId} from '../../transformers/openai/responses/continuation.js';
import {
  buildUpstreamEndpointRequest,
  resolveUpstreamEndpointCandidates,
  type UpstreamEndpoint,
} from '../../services/upstreamEndpointRuntime.js';
import {
  getUpstreamEndpointRuntimeStateSnapshot,
  recordUpstreamEndpointFailure,
  recordUpstreamEndpointSuccess,
} from '../../services/upstreamEndpointRuntimeMemory.js';
import { ensureModelAllowedForDownstreamKey, getDownstreamRoutingPolicy, recordDownstreamCostUsage } from '../../services/downstreamPolicyRequest.js';
import { buildUpstreamUrl } from '../orchestration/upstreamRequest.js';
import { executeEndpointFlow, type BuiltEndpointRequest } from '../orchestration/endpointFlow.js';
import { createRedactionSession } from '../redactionRuntime.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import { getProxyAuthContext, getProxyResourceOwner } from '../../middleware/auth.js';
import { promoteRequiredEndpointCandidateAfterProtocolError } from '../../transformers/shared/endpointCompatibility.js';
import {
  clampBuiltBodyToEffortCeiling,
  isEffortRejectionRetryable,
  isThinkingPassbackRetryable,
  recoverForEffortRejection,
  recoverForThinkingPassback,
} from './effortRecovery.js';
import { readReasoningEffortFromBody } from '../../services/reasoningEffort.js';

import {
  ProxyInputFileResolutionError,
  resolveResponsesBodyInputFiles,
} from '../../services/proxyInputFileResolver.js';
import {
  collectResponsesFinalPayloadFromSse,
  collectResponsesFinalPayloadFromSseText,
  createSingleChunkStreamReader,
  looksLikeResponsesSseText,
} from '../runtime/responsesSseFinal.js';
import {
  createGeminiCliStreamReader,
  unwrapGeminiCliPayload,
} from '../../transformers/gemini/generate-content/cliBridge.js';
import { isCodexResponsesSurface } from '../cliProfiles/codexProfile.js';
import { getObservedResponseMeta } from '../firstByteTimeout.js';
import { createIdleGuardedStreamReader } from '../streamIdleTimeout.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../executors/types.js';
import { runCodexHttpSessionTask } from '../runtime/codexHttpSessionQueue.js';
import {buildCodexSessionResponseStoreKey, clearCodexSessionResponseId, getCodexSessionResponseId} from '../runtime/codexSessionResponseStore.js';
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
import { maybeHandleWebSearchOnlySimulation } from '../webSearchSimulation.js';
import {
  getProxyMaxChannelRetries,
} from '../../services/proxyChannelRetry.js';
import { resolveSurfaceFirstByteWindowMs } from '../surfaceFirstByteWindow.js';
import { setRequestTraceIdHeader, resolveRequestTraceId } from '../../services/requestTraceId.js';
import { mapUpstreamErrorForClient } from '../../shared/siteProtocolProfile.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { buildProxyFailureDisposition } from '../../services/siteFailureClassification.js';
import { parseUpstreamRetryHint } from '../../services/upstreamRetryAfter.js';
import { shouldAbortSameSiteEndpointFallback, resolveFailoverBackoffMs, sleepMs, canRetryInPlaceForRecoveringFailure, isRecoveringTransientFailure, shouldGraceRetryInPlaceOnce, shouldInPlaceRetryEmptyContentOnce, resolveMinuteRateLimitRetryWaitMs, MINUTE_RATE_LIMIT_MAX_WAIT_MS } from '../../services/proxyRetryPolicy.js';
import {
  acquireSurfaceChannelLease,
  bindSurfaceStickyChannel,
  buildMinuteRateLimitKey,
  buildSurfaceChannelBusyMessage,
  buildSurfaceStickySessionKey,
  clearSurfaceChannelAffinity,
  clearSurfaceStickyChannel,
  createSurfaceFailureToolkit,
  createSurfaceDispatchRequest,
  getSurfaceStickyPreferredChannelId,
  recordSurfaceSuccess,
  selectSurfaceChannelForAttempt,
  wireStreamCancelOnClientDisconnect,
  wireReplyGoneAbortSignal,
} from './sharedSurface.js';
import { proxyChannelCoordinator } from '../../services/proxyChannelCoordinator.js';
import {
  buildSurfaceProxyDebugResponseHeaders,
  captureSurfaceProxyDebugSuccessResponseBody,
  parseSurfaceProxyDebugTextPayload,
  reserveSurfaceProxyDebugAttemptBase,
  safeFinalizeSurfaceProxyDebugTrace,
  safeInsertSurfaceProxyDebugAttempt,
  safeUpdateSurfaceProxyDebugAttempt,
  safeUpdateSurfaceProxyDebugCandidates,
  safeUpdateSurfaceProxyDebugSelection,
  startSurfaceProxyDebugTrace,
} from '../../services/proxyDebugTraceRuntime.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import {
  resolveNoChannelFailure,
  canRetryChannelSelection,
  getTesterForcedChannelId,
  resolveProxyFailoverLimits,
} from '../channelSelection.js';
import { canFailoverToNextChannel, endRawReplyQuietly, isClientDisconnectError, isDownstreamReplyGone, isFastifyReplyCommitted, sendReplyIfWritable } from '../replySafety.js';
import {carriesResponsesFileUrlInput, finalizeRetryAsExecutionFailure, finalizeRetryAsUpstreamFailure, getCodexSessionHeaderValue, isRecord, isResponsesWebsocketTransportRequest, rememberCodexSessionResponseId, wantsNativeResponsesReasoning} from './openAiResponsesSurface.pure.js';
type UsageSummary = ReturnType<typeof parseProxyUsage>;

export async function handleOpenAiResponsesSurfaceRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  downstreamPath: '/v1/responses' | '/v1/responses/compact',
) {
    const body = request.body as Record<string, unknown>;
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body,
    });
    const defaultEncryptedReasoningInclude = isCodexResponsesSurface(
      request.headers as Record<string, unknown>,
    );
    if (!isResponsesWebsocketTransportRequest(request.headers as Record<string, unknown>)) {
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
    const downstreamPolicy = getDownstreamRoutingPolicy(request);
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    // Context-aware routing requirement (estimated input + output budget + margin).
    const contextRequirement = resolveRequestContextRequirement(request.body, {
      defaultOutputTokens: config.contextRoutingDefaultOutputTokens,
      marginPct: config.contextRoutingMarginPct,
    });
  // Conversation length this request already carries: a site whose
  // learned turn cap is reached answers with a terminal 4xx, so routing
  // skips it up front (same capability store as the context window).
  const conversationTurns = countAssistantTurns(request.body);
    let maxRetries = getProxyMaxChannelRetries();
  let failoverBudgetMs = 0;
  try {
    const eligibleCount = await tokenRouter.countEligibleChannels(requestedModel, downstreamPolicy, [], { requiredContextTokens: contextRequirement.requiredTokens });
    const limits = resolveProxyFailoverLimits(eligibleCount);
    maxRetries = limits.maxRetries;
    failoverBudgetMs = limits.budgetMs;
  } catch {
    // keep static maxRetries fallback
  }

    const requestTraceId = resolveRequestTraceId(request.headers);
    setRequestTraceIdHeader(reply, requestTraceId);
    const failureToolkit = createSurfaceFailureToolkit({
      warningScope: 'responses',
      downstreamPath,
      maxRetries,
      clientContext,
      downstreamApiKeyId,
      traceId: requestTraceId,
      backoffMs: config.proxyFailoverBackoffMs,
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
    const finalizeDebugFailure = async (status: number, payload: unknown, upstreamPath: string | null = null) => {
      await safeFinalizeSurfaceProxyDebugTrace(debugTrace, {
        finalStatus: 'failed',
        finalHttpStatus: status,
        finalUpstreamPath: upstreamPath,
        finalResponseHeaders: {
          'content-type': 'application/json',
        },
        finalResponseBody: payload,
      });
    };
    const finalizeDebugSuccess = async (status: number, upstreamPath: string | null, responseHeaders: unknown, responseBody: unknown) => {
      await safeFinalizeSurfaceProxyDebugTrace(debugTrace, {
        finalStatus: 'success',
        finalHttpStatus: status,
        finalUpstreamPath: upstreamPath,
        finalResponseHeaders: responseHeaders as Record<string, unknown> | null,
        finalResponseBody: responseBody,
      });
    };
    const excludeChannelIds: number[] = [];
    const appendExcludedSiteChannels = async (siteId?: number | null) => {
      const normalizedSiteId = typeof siteId === 'number' && Number.isFinite(siteId) ? Math.trunc(siteId) : 0;
      if (normalizedSiteId <= 0) return;
      try {
        const channelIds = await tokenRouter.listChannelIdsForSite(requestedModel, normalizedSiteId, downstreamPolicy);
        for (const channelId of channelIds) {
          if (!excludeChannelIds.includes(channelId)) {
            excludeChannelIds.push(channelId);
          }
        }
      } catch {
        // best-effort
      }
    };
    const requestStartedAtMs = Date.now();
    let retryCount = 0;
    // See chatSurface: when the failover budget is exhausted but every failure
    // was transient-recovering (403 block / 429 / 5xx), one final retry after
    // the backoff window re-selects from the full pool so the previously-good
    // channel can be picked again instead of failing fast.
    let allFailuresRecovering = true;
    let recoveryPass = false;
    let inPlaceRetryChannel: Awaited<ReturnType<typeof tokenRouter.selectChannel>> = null;

    // Grace-window in-place retries are bounded to ONE per request (see
    // chatSurface for rationale): a second same-channel retry rarely helps.
    let graceRetriedOnce = false;
    // 空内容（含 pure-thinking 截断）：同站同账号原地重试一次，失败才切站。
    let emptyContentRetriedOnce = false;
    // 分钟级限流：同渠道等窗口后重发一次（见 chatSurface 的同一决策）。
    let minuteRateLimitRetriedOnce = false;
    let minuteRateLimitWaitedMs = 0;
    // 限流等待前先交回渠道槽位，见 chatSurface 的同一处理。
    let currentChannelLease: { release(): void } | null = null;
    const releaseCurrentLease = () => {
      currentChannelLease?.release();
      currentChannelLease = null;
    };
    const lastRetryFailure = {
      current: null as ReturnType<typeof finalizeRetryAsUpstreamFailure> | null,
    };
    // Non-SSE body read guards, same as chatSurface: an upstream that stalls
    // mid-body must fail on its own deadline (stream idle window) and a
    // downstream disconnect must cancel the read instead of draining it.
    const bodyReadGuards = {
      idleTimeoutMs: resolveProxyStreamIdleTimeoutMs(),
      signal: wireReplyGoneAbortSignal(reply),
    };
    const rememberRetryFailure = (status: number, message: string) => {
      const mapped = mapUpstreamErrorForClient(status, message);
      lastRetryFailure.current = {
        action: 'respond' as const,
        status: mapped.status ?? status,
        payload: {
          error: {
            message: mapped.message,
            type: 'upstream_error' as const,
          },
        },
      };
    };
    /**
     * Single arbitration point for a failed attempt: decide whether the request
     * may be retried (same channel in place, or another channel) and, when it
     * may not, send the terminal response. The four call sites below used to
     * carry byte-for-byte copies of this state machine; keeping one copy is
     * what makes chat and responses agree on retry/grace/empty-content rules.
     *
     * `reason` is the value fed to the retry policy (may be null on the catch
     * paths); `retryFailureReason` is the text memoised for the terminal
     * fallback and defaults to `reason`.
     */
    type AttemptFailureOutcome =
      | Awaited<ReturnType<typeof failureToolkit.handleDetectedFailure>>
      | Awaited<ReturnType<typeof failureToolkit.handleUpstreamFailure>>
      | Awaited<ReturnType<typeof failureToolkit.handleExecutionError>>;
    const continueAttemptOrTerminate = async (args: {
      selected: NonNullable<Awaited<ReturnType<typeof tokenRouter.selectChannel>>>;
      failureOutcome: AttemptFailureOutcome;
      status: number;
      reason: string | null;
      retryFailureReason?: string;
      finalizeTerminalRetry: () =>
        | ReturnType<typeof finalizeRetryAsUpstreamFailure>
        | ReturnType<typeof finalizeRetryAsExecutionFailure>;
      upstreamPath: string | null;
      /** Upstream reset hint for this failure (Retry-After / ratelimit-reset). */
      retryAfterMs?: number | null;
      /** The generic catch path never memoised its retry failure; keep that. */
      rememberFailure?: boolean;
    }): Promise<'retried' | 'terminal'> => {
      const inPlaceRecoveringRetry = !canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })
        && canRetryInPlaceForRecoveringFailure(retryCount, args.status, args.reason, config.proxyFailoverBackoffMs);
      const terminalFailureOutcome = args.failureOutcome.action === 'retry'
        ? (
          canFailoverToNextChannel(reply)
          && (canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs }) || inPlaceRecoveringRetry || shouldInPlaceRetryEmptyContentOnce(emptyContentRetriedOnce, args.reason) || (args.failureOutcome.minuteRateLimitRetry === true && !minuteRateLimitRetriedOnce))
            ? null
            : args.finalizeTerminalRetry()
        )
        : args.failureOutcome;
      if (!terminalFailureOutcome) {
        if (!isRecoveringTransientFailure(args.status, args.reason)) {
          allFailuresRecovering = false;
        }
        // 分钟级限流：先等窗口，再用同一渠道重发一次；不换站、不退亲和。
        // 只看动作不够（普通重试也是同一个动作），必须同时确认失败类别。
        if (args.failureOutcome.action === 'retry' && args.failureOutcome.minuteRateLimitRetry === true
          && buildProxyFailureDisposition({ status: args.status, errorText: args.reason }).class === 'minute_rate_limit') {
          const requestKey = buildMinuteRateLimitKey(args.selected);
          const waitMs = resolveMinuteRateLimitRetryWaitMs({
            alreadyRetried: minuteRateLimitRetriedOnce,
            waitedMs: minuteRateLimitWaitedMs,
            upstreamRetryAfterMs: args.retryAfterMs ?? null,
            budgetMs: MINUTE_RATE_LIMIT_MAX_WAIT_MS,
          });
          if (waitMs > 0 && requestKey) {
            minuteRateLimitRetriedOnce = true;
            inPlaceRetryChannel = args.selected;
            releaseCurrentLease();
            minuteRateLimitWaitedMs += await proxyChannelCoordinator.awaitMinuteRateLimitWindow({
              key: requestKey,
              waitMs,
              budgetMs: MINUTE_RATE_LIMIT_MAX_WAIT_MS - minuteRateLimitWaitedMs,
            });
            return 'retried';
          }
        }
        // Grace window: stay on the same channel for a configurable grace
        // period on transient-recovering failures (WAF/429/5xx) before
        // failing over, so the upstream gets a chance to self-heal.
        if (shouldGraceRetryInPlaceOnce(graceRetriedOnce, Date.now() - requestStartedAtMs, config.proxyRecoveringGraceMs, args.status, args.reason)) {
          graceRetriedOnce = true;
          inPlaceRetryChannel = args.selected;
          await sleepMs(resolveFailoverBackoffMs(args.status, args.reason, config.proxyFailoverBackoffMs));
          return 'retried';
        }
        // 空内容（含 pure-thinking 截断）失败：同站同账号原地重试一次，失败才切站。
        if (shouldInPlaceRetryEmptyContentOnce(emptyContentRetriedOnce, args.reason)) {
          emptyContentRetriedOnce = true;
          inPlaceRetryChannel = args.selected;
          return 'retried';
        }
        if (inPlaceRecoveringRetry) {
          inPlaceRetryChannel = args.selected;
          await sleepMs(resolveFailoverBackoffMs(args.status, args.reason, config.proxyFailoverBackoffMs));
          retryCount += 1;
          return 'retried';
        }
        if (args.failureOutcome.action === 'retry') {
          if (args.rememberFailure !== false) {
            rememberRetryFailure(args.status, args.retryFailureReason ?? args.reason ?? 'unknown error');
          }
          await appendExcludedSiteChannels(args.failureOutcome.excludeSiteId);
        }
        await sleepMs(resolveFailoverBackoffMs(args.status, args.reason, config.proxyFailoverBackoffMs));
        retryCount += 1;
        return 'retried';
      }
      await finalizeDebugFailure(terminalFailureOutcome.status, terminalFailureOutcome.payload, args.upstreamPath);
      sendReplyIfWritable(reply, terminalFailureOutcome.status, terminalFailureOutcome.payload);
      return 'terminal';
    };
    // Hard cap on loop iterations (attempts + recovery pass), same failsafe as
    // chatSurface: every continue path is currently bounded, but a future gate
    // regression must hit a terminal 502 instead of a hot loop.
    let loopGuard = 0;
    const LOOP_GUARD_MAX = 16;
    while (true) {
      if (++loopGuard > LOOP_GUARD_MAX) {
        console.error(`[proxy/responses] attempt loop exceeded LOOP_GUARD_MAX (${LOOP_GUARD_MAX}); failing request.`);
        await reportProxyAllFailed({
          model: requestedModel,
          reason: 'Attempt loop exceeded the safety cap',
          outcome: 'request_failed',
          attemptedChannels: excludeChannelIds.length,
          configuredAttempts: maxRetries + 1,
        });
        const guardPayload = {
          error: { message: 'Upstream attempt loop exceeded the safety cap', type: 'server_error' as const },
        };
        await finalizeDebugFailure(502, guardPayload, null);
        sendReplyIfWritable(reply, 502, guardPayload);
        return reply;
      }
      if (retryCount > maxRetries && !recoveryPass) {
        if (allFailuresRecovering && config.proxyFailoverBackoffMs > 0) {
          // One recovery pass: clear exclusions so the previously-good channel
          // can be re-selected, wait for the recovery window, then retry. Keep
          // retryCount non-zero so selection does NOT trigger the expensive
          // first-attempt route refresh against every upstream.
          recoveryPass = true;
          excludeChannelIds.length = 0;
          // Recovery: prefer the last-success channel (the one that was working
          // before transient failures started) instead of a weighted-random
          // re-select which may pick another failing site.
          const lsChannelId = proxyChannelCoordinator.getLastSuccessChannelId({
            requestedModel,
            downstreamApiKeyId,
          });
          if (lsChannelId) {
            await tokenRouter.clearFailureCooldown(lsChannelId);
            const lsSelected = await tokenRouter.selectPreferredChannel(
              requestedModel, lsChannelId, downstreamPolicy, [],
            );
            if (lsSelected) {
              inPlaceRetryChannel = lsSelected;
            }
          }
          await sleepMs(config.proxyFailoverBackoffMs);
          continue;
        }
        break;
      }
      const stickyPreferredChannelId = !inPlaceRetryChannel && retryCount === 0
        ? getSurfaceStickyPreferredChannelId(stickySessionKey)
        : null;
      const selected: Awaited<ReturnType<typeof tokenRouter.selectChannel>> = inPlaceRetryChannel ?? await selectSurfaceChannelForAttempt({
        requestedModel,
        downstreamPolicy,
        excludeChannelIds,
        retryCount,
        stickySessionKey,
        forcedChannelId,
        downstreamApiKeyId,
        requiredContextTokens: contextRequirement.requiredTokens,
        ...(conversationTurns > 0 ? { requiredTurns: conversationTurns } : {}),
      });
      inPlaceRetryChannel = null;

      if (!selected) {
        if (lastRetryFailure.current) {
          const terminalFailure = lastRetryFailure.current;
          await finalizeDebugFailure(
            terminalFailure.status,
            terminalFailure.payload,
            null,
          );
          return reply.code(terminalFailure.status).send(terminalFailure.payload);
        }
        const noChannel = await resolveNoChannelFailure({
          requestedModel,
          downstreamPolicy,
          retryCount,
          forcedChannelId,
        });
        if (noChannel.reportAllFailed) {
          await reportProxyAllFailed({
            model: requestedModel,
            reason: forcedChannelId ? noChannel.payload.error.message : 'No available channels after retries',
            outcome: forcedChannelId ? 'request_failed' : 'no_available_channels',
            attemptedChannels: excludeChannelIds.length,
            configuredAttempts: maxRetries + 1,
          });
        }
        await finalizeDebugFailure(noChannel.status, noChannel.payload, null);
        return reply.code(noChannel.status).send(noChannel.payload);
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
        selectedRouteId: selected.channel.routeId ?? null,
        selectedAccountId: selected.account.id,
        selectedSiteId: selected.site.id,
        selectedSitePlatform: selected.site.platform,
      });

      const modelName = selected.actualModel || requestedModel;
      const isCodexSite = String(selected.site.platform || '').trim().toLowerCase() === 'codex';
      const codexSessionId = isCodexSite
        ? getCodexSessionHeaderValue(request.headers as Record<string, string>)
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
      const owner = getProxyResourceOwner(request);
      let normalizedResponsesBody: Record<string, unknown> = {
        ...requestEnvelope.parsed.normalizedBody,
        model: modelName,
        stream: isStream,
      };
      const serviceTierPolicy = applyOpenAiServiceTierPolicy({
        body: normalizedResponsesBody,
        context: {
          requestedModel,
          actualModel: modelName,
          sitePlatform: selected.site.platform,
        },
        rules: config.openAiServiceTierRules,
      });
      if (!serviceTierPolicy.ok) {
        await finalizeDebugFailure(serviceTierPolicy.statusCode, serviceTierPolicy.payload, null);
        return reply.code(serviceTierPolicy.statusCode).send(serviceTierPolicy.payload);
      }
      normalizedResponsesBody = serviceTierPolicy.body;
      if (body.generate === false) {
        normalizedResponsesBody.generate = false;
      }
      if (owner) {
        try {
          normalizedResponsesBody = await resolveResponsesBodyInputFiles(normalizedResponsesBody, owner);
        } catch (error) {
          if (error instanceof ProxyInputFileResolutionError) {
            return reply.code(error.statusCode).send(error.payload);
          }
          throw error;
        }
      }
      const openAiBody = openAiResponsesTransformer.inbound.toOpenAiBody(
        normalizedResponsesBody,
        modelName,
        isStream,
        { defaultEncryptedReasoningInclude },
      );
      const conversationFileSummary = summarizeConversationFileInputsInOpenAiBody(openAiBody);
      const hasNonImageFileInput = conversationFileSummary.hasDocument;
      const prefersNativeResponsesReasoning = wantsNativeResponsesReasoning(normalizedResponsesBody);
      const responsesConversationFileSummary = summarizeConversationFileInputsInResponsesBody(normalizedResponsesBody);
      const requiresNativeResponsesFileUrl = responsesConversationFileSummary.hasRemoteDocumentUrl
        || carriesResponsesFileUrlInput(normalizedResponsesBody.input);
      const endpointCandidates: UpstreamEndpoint[] = isCompactRequest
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
          },
        );
      const endpointRuntimeContext = {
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
          isCodexSite,
          requiresNativeResponsesFileUrl,
          isCompactRequest,
        },
      });
      const executeEndpointResultForSiteApiBaseUrl = async (siteApiBaseUrl: string) => {
        const forceResponsesUpstreamStream = shouldForceResponsesUpstreamStream({
          sitePlatform: selected.site.platform,
          isCompactRequest,
        });
        const buildEndpointRequest = (endpoint: 'chat' | 'messages' | 'responses') => {
          const upstreamStream = isStream || (forceResponsesUpstreamStream && endpoint === 'responses');
          const responsesOriginalBody = (
            endpoint === 'responses'
            && isCodexSite
            && codexSessionStoreKey
            && shouldInferResponsesPreviousResponseId(
              normalizedResponsesBody,
              getCodexSessionResponseId(codexSessionStoreKey),
            )
          )
            ? withResponsesPreviousResponseId(
              normalizedResponsesBody,
              getCodexSessionResponseId(codexSessionStoreKey)!,
            )
            : normalizedResponsesBody;
          const endpointRequest = buildUpstreamEndpointRequest({
            endpoint,
            modelName,
            stream: upstreamStream,
            tokenValue: selected.tokenValue,
            sitePlatform: selected.site.platform,
            siteUrl: siteApiBaseUrl,
            openaiBody: openAiBody,
            downstreamFormat: 'responses',
            responsesOriginalBody,
            downstreamHeaders: request.headers as Record<string, unknown>,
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
          // A relay that already told us a value is not in its ladder must not
          // be sent that value again — clamp the built body to the ceiling
          // learned for this site+protocol (see siteReasoningEffortCapabilityService).
          clampBuiltBodyToEffortCeiling(requestBody, selected.site.id, endpoint);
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
          site: selected.site,
          siteUrl: siteApiBaseUrl,
          accountExtraConfig: selected.account.extraConfig,
        });
        const dispatchRequest = (
          endpointRequest: BuiltEndpointRequest,
          targetUrl?: string,
          signal?: AbortSignal,
        ) => {
          if (!isCodexSite || !endpointRequest.path.startsWith('/responses')) {
            return baseDispatchRequest(endpointRequest, targetUrl, signal);
          }
          const sessionId = getCodexSessionHeaderValue(endpointRequest.headers);
          return runCodexHttpSessionTask(
            codexSessionStoreKey || sessionId,
            () => baseDispatchRequest(endpointRequest, targetUrl, signal),
          );
        };
        const endpointStrategy = openAiResponsesTransformer.compatibility.createEndpointStrategy({
          isStream: isStream || forceResponsesUpstreamStream,
          requiresNativeResponsesFileUrl,
          sitePlatform: selected.site.platform,
        });
        const tryRecover = async (ctx: Parameters<NonNullable<typeof endpointStrategy.tryRecover>>[0]) => {
          // An effort verdict names the body, not the endpoint representation:
          // the bounded in-place retry owns it, so the compatibility retry must
          // not spend the one attempt on an equivalent body.
          if (isEffortRejectionRetryable(ctx.response.status, ctx.rawErrText)) return null;
          if (
            ctx.request.endpoint === 'responses'
            && isResponsesPreviousResponseNotFoundError({
              rawErrText: ctx.rawErrText,
            })
          ) {
            if (codexSessionStoreKey) {
              clearCodexSessionResponseId(codexSessionStoreKey);
            }
            const previousResponseRecovery = stripResponsesPreviousResponseId(ctx.request.body);
            if (previousResponseRecovery.removed) {
              const recoveredRequest = {
                ...ctx.request,
                body: previousResponseRecovery.body,
              };
              const recoveredResponse = await ctx.dispatchRecoveryRequest(recoveredRequest, ctx.targetUrl);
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
              ctx.rawErrText = await readRuntimeResponseText(recoveredResponse, bodyReadGuards).catch(() => 'unknown error');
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
            const normalizedSitePlatform = String(selected.site.platform || '').trim().toLowerCase();
            const recoveredUpstreamStream = shouldForceResponsesUpstreamStream({
              sitePlatform: selected.site.platform,
              isCompactRequest: false,
            });
            const recoveredHeaders = { ...ctx.request.headers } as Record<string, string>;
            delete (recoveredHeaders as Record<string, unknown>).Accept;
            if (recoveredUpstreamStream) {
              recoveredHeaders.accept = 'text/event-stream';
            }
            const recoveredBody = isRecord(ctx.request.body)
              ? { ...ctx.request.body }
              : ctx.request.body;
            if (isRecord(recoveredBody)) {
              if (recoveredUpstreamStream) {
                recoveredBody.stream = true;
              }
              if (normalizedSitePlatform === 'codex' || normalizedSitePlatform === 'sub2api') {
                recoveredBody.store = false;
              }
            }
            const recoveredRequest = {
              ...ctx.request,
              path: ctx.request.path.replace(/\/compact$/, ''),
              headers: recoveredHeaders,
              body: recoveredBody,
            };
            const recoveredTargetUrl = buildUpstreamUrl(siteApiBaseUrl, recoveredRequest.path);
            const recoveredResponse = await ctx.dispatchRecoveryRequest(recoveredRequest, recoveredTargetUrl);
            if (recoveredResponse.ok) {
              return {
                upstream: recoveredResponse,
                upstreamPath: recoveredRequest.path,
                request: recoveredRequest,
                targetUrl: recoveredTargetUrl,
              };
            }
            ctx.request = recoveredRequest;
            ctx.response = recoveredResponse;
            ctx.rawErrText = await readRuntimeResponseText(recoveredResponse, bodyReadGuards).catch(() => 'unknown error');
          }
          // An effort rejection is a request-shape verdict about the effort
          // VALUE, not about the body/header shape: the compatibility replay
          // below rebuilds bodies for protocol-shape mismatches (it would
          // preserve an unaccepted `max` or drop `reasoning` entirely), so it
          // cannot help and must not swallow the verdict before the shared
          // effort recovery (onAttemptFailure + in-place retry) handles it.
          if (isEffortRejectionRetryable(ctx.response.status, ctx.rawErrText)) {
            return null;
          }
          return endpointStrategy.tryRecover(ctx);
        };

        const debugAttemptBase = reserveSurfaceProxyDebugAttemptBase(debugTrace, endpointCandidates.length);
        // Same survival-curve window as the chat surface: responses and chat
        // hit the same relay fleet, so they must not disagree on how long a
        // silent upstream may stay silent.
        // Same decision as every other surface: responses and chat hit the same
        // relay fleet, so they must not disagree on how long a silent upstream
        // may stay silent — and neither may the gemini-native door.
        const firstByteTimeoutMs = resolveSurfaceFirstByteWindowMs({
          routeId: selected.channel.routeId,
          siteId: selected.site.id,
          modelName: requestedModel,
          isStream,
          retryCount,
        });
        return executeEndpointFlow({
          siteUrl: siteApiBaseUrl,
          requestOverrideRules: selected.channel.requestOverrideRules ?? null,
          paramOverride: selected.site.paramOverride ?? null,
          disableCrossProtocolFallback: isCompactRequest || config.disableCrossProtocolFallback,
          firstByteTimeoutMs,
          bodyReadOptions: bodyReadGuards,
          endpointCandidates,
          buildRequest: (endpoint) => buildEndpointRequest(endpoint),
          dispatchRequest,
          tryRecover,
          // Overrides (paramOverride/requestOverrideRules) merge AFTER the
          // build-time clamp, so clamp the FINAL body too — a configured
          // override must not resurrect a value this relay already rejected.
          enforceEffortCeiling: (body, endpoint) => {
            clampBuiltBodyToEffortCeiling(body, selected.site.id, endpoint);
          },
          maskRequestBody: redaction
            ? (body) => redaction.maskBody(body) as Record<string, unknown>
            : undefined,
          shouldAbortRemainingEndpoints: (ctx) => shouldAbortSameSiteEndpointFallback(
            ctx.response.status,
            ctx.rawErrText || ctx.errText,
          ),
          // An effort rejection is a request-shape verdict, not a channel-health
          // signal: the relay answered instantly and told us which ladder it
          // accepts. onAttemptFailure just downgraded the shared bodies, so
          // redispatch the SAME endpoint on this channel immediately instead of
          // cascading elsewhere with a value other relays may also refuse
          // (same contract as the chat surface — see effortRecovery.ts).
          shouldRetryInPlace: (ctx) => isEffortRejectionRetryable(
            ctx.response.status,
            ctx.rawErrText || ctx.errText,
            readReasoningEffortFromBody(ctx.request?.body),
          ) || isThinkingPassbackRetryable(ctx.response.status, ctx.rawErrText || ctx.errText),
          onAttemptFailure: async (ctx) => {
            // A 400 that names the effort means the value we forwarded is not in
            // this upstream's accepted ladder (low/medium/high relays reject
            // `max`; Anthropic message conversions reject `xhigh`). Step the
            // value(s) in the shared source bodies down one rung so the
            // in-place retry (and the failover retry) carry an accepted value.
            // Applies to every source body the endpoint builder reads:
            // responses-format (normalizedResponsesBody) and the openai-format
            // body used for chat/messages upstream endpoints. Only a rejection
            // downgrades — the first attempt always sends what the client asked.
            recoverForEffortRejection({
              status: ctx.response.status,
              errText: ctx.rawErrText || ctx.errText,
              siteId: selected.site.id,
              endpoint: ctx.request.endpoint,
              bodies: [normalizedResponsesBody, openAiBody],
              // The relay judged the FINAL outbound body (overrides merged);
              // learning must use its effort, not the source's client value.
              rejectedBody: ctx.request.body,
            });
            recoverForThinkingPassback({
              status: ctx.response.status,
              errText: ctx.rawErrText || ctx.errText,
              bodies: [normalizedResponsesBody, openAiBody],
              rejectedBody: ctx.request.body,
            });
            const thinkingPassback = isThinkingPassbackRetryable(
              ctx.response.status,
              ctx.rawErrText || ctx.errText,
            );
            const memoryWrite = isCompactRequest || thinkingPassback
              ? null
              : recordUpstreamEndpointFailure({
                ...endpointRuntimeContext,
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
              memoryWrite,
            });
          },
          onAttemptSuccess: async (ctx) => {
            const memoryWrite = isCompactRequest
              ? null
              : recordUpstreamEndpointSuccess({
                ...endpointRuntimeContext,
                endpoint: ctx.request.endpoint,
              });

            const responseBody = await captureSurfaceProxyDebugSuccessResponseBody(debugTrace, ctx);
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
              memoryWrite,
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
        clearSurfaceChannelAffinity({
          stickySessionKey,
          selected,
          requestedModel,
          downstreamApiKeyId,
        });
      const busyMessage = buildSurfaceChannelBusyMessage(leaseResult.waitMs);
      await failureToolkit.log({
        selected,
            modelRequested: requestedModel,
        status: 'failed',
        httpStatus: 503,
        latencyMs: leaseResult.waitMs,
        errorMessage: busyMessage,
        retryCount,
      });
      // A saturated channel must leave a failure mark: without one the retry
      // below reselects the same "Channel busy" channel.
      await failureToolkit.recordChannelFailure({
        selected,
        modelName,
        status: 503,
        errorText: busyMessage,
      });
      if (
        canFailoverToNextChannel(reply)
        && retryCount < maxRetries
        && canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })
      ) {
        retryCount += 1;
        continue;
      }
        await finalizeDebugFailure(503, {
          error: {
            message: busyMessage,
            type: 'server_error',
          },
        });
        sendReplyIfWritable(reply, 503, {
          error: {
            message: busyMessage,
            type: 'server_error',
          },
        });
        return reply;
      }
      const channelLease = leaseResult.lease;
      currentChannelLease = channelLease;
      const redaction = createRedactionSession(selected.site, {
        downstreamPath: request.url,
        modelRequested: requestedModel,
        modelActual: modelName,
        siteId: selected.site.id,
        siteName: selected.site.name,
        clientKind: 'responses',
      });

      try {
        const endpointResult = await runWithSiteApiEndpointPool(selected.site, async (target) => {
          const result = await executeEndpointResultForSiteApiBaseUrl(target.baseUrl);
          if (!result.ok) {
            const upstreamFailure = new SiteApiEndpointRequestError(result.errText || 'unknown error', {
              status: result.status || 502,
              rawErrText: result.rawErrText || result.errText || 'unknown error',
              retryAfterMs: result.retryAfterMs ?? null,
            }) as SiteApiEndpointRequestError & { siteApiEndpointUpstreamFailure?: boolean };
            upstreamFailure.siteApiEndpointUpstreamFailure = true;
            throw upstreamFailure;
          }
          return result;
        });

        const upstream = endpointResult.upstream;
        const successfulUpstreamPath = endpointResult.upstreamPath;
        const firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;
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
          let streamStarted = false;
          const startSseResponse = () => {
            if (streamStarted) return;
            if (isFastifyReplyCommitted(reply)) {
              streamStarted = true;
              return;
            }
            streamStarted = true;
            reply.hijack();
            reply.raw.statusCode = 200;
            reply.raw.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
            reply.raw.setHeader('Cache-Control', 'no-cache, no-transform');
            reply.raw.setHeader('Connection', 'keep-alive');
            reply.raw.setHeader('X-Accel-Buffering', 'no');
          };

          let parsedUsage: UsageSummary = {
            promptTokens: 0,
            completionTokens: 0,
            totalTokens: 0,
            cacheReadTokens: 0,
            cacheCreationTokens: 0,
            promptTokensIncludeCache: null,
            reasoningTokens: 0,
          };
          let upstreamUsagePresent = false;
          const failStreamAttempt = async (errorMessage: string | null, latency: number) => {
            const reason = errorMessage || 'stream processing failed';
            clearSurfaceChannelAffinity({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
            });
            if (!isFastifyReplyCommitted(reply)) {
              const failureOutcome = await failureToolkit.handleDetectedFailure({
                selected, requestedModel, modelName,
                failure: { status: 502, reason },
                isStream: true, firstByteLatencyMs,
                latencyMs: latency, retryCount,
                promptTokens: parsedUsage.promptTokens,
                completionTokens: parsedUsage.completionTokens,
                totalTokens: parsedUsage.totalTokens,
                upstreamPath: successfulUpstreamPath,
                upstreamHeaders: upstream.headers,
              });
              return continueAttemptOrTerminate({
                selected, failureOutcome, status: 502, reason,
                finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(502, reason),
                upstreamPath: successfulUpstreamPath,
              });
            }
            await failureToolkit.recordStreamFailure({
              selected,
              requestedModel,
              modelName,
              errorMessage: reason,
              isStream: true,
              firstByteLatencyMs,
              latencyMs: latency,
              retryCount,
              promptTokens: parsedUsage.promptTokens,
              completionTokens: parsedUsage.completionTokens,
              totalTokens: parsedUsage.totalTokens,
              upstreamPath: successfulUpstreamPath,
              runtimeFailureStatus: 502,
            });
            await finalizeDebugFailure(502, {
              error: { message: reason, type: 'stream_error' },
            }, successfulUpstreamPath);
            return 'terminal';
          };
          const writeOut = (chunk: string) => {
            const restorer = redaction?.stream();
            reply.raw.write(restorer ? restorer.push(chunk) : chunk);
          };
          const writeLines = (lines: string[]) => {
            if (lines.length === 0) return;
            startSseResponse();
            for (const line of lines) writeOut(line);
          };
          const streamResponse = {
            end() {
              if (streamStarted) {
                const rest = redaction?.stream().finish();
                if (rest) reply.raw.write(rest);
                {
                  const rest = redaction?.stream().finish();
                  if (rest) reply.raw.write(rest);
                }
                reply.raw.end();
              }
            },
          };
          const websocketTransportRequest = isResponsesWebsocketTransportRequest(request.headers as Record<string, unknown>);
          const streamSession = openAiResponsesTransformer.proxyStream.createSession({
            modelName,
            successfulUpstreamPath,
            getUsage: () => parsedUsage,
            onParsedPayload: (payload) => {
              if (payload && typeof payload === 'object') {
                upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(payload);
                parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(payload));
                if (codexSessionStoreKey) {
                  rememberCodexSessionResponseId(codexSessionStoreKey, payload);
                }
              }
            },
            writeLines,
            writeRaw: (chunk) => {
              startSseResponse();
              writeOut(chunk);
            },
          });
          if (!upstreamContentType.includes('text/event-stream')) {
            const rawText = await readRuntimeResponseText(upstream, bodyReadGuards);
            if (looksLikeResponsesSseText(rawText)) {
              const streamResult = await streamSession.run(
                createSingleChunkStreamReader(rawText),
                streamResponse,
              );
              const latency = Date.now() - startTime;
	              if (streamResult.status === 'failed') {
	                if (await failStreamAttempt(streamResult.errorMessage, latency) === 'retried') continue;
	                return reply;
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
            requestedModel,
            downstreamApiKeyId,
          });
	              return;
	            }
            let upstreamData: unknown = rawText;
            try {
              upstreamData = JSON.parse(rawText);
            } catch {
              upstreamData = rawText;
            }
            if (String(selected.site.platform || '').trim().toLowerCase() === 'gemini-cli') {
              upstreamData = unwrapGeminiCliPayload(upstreamData);
            }
            if (codexSessionStoreKey) {
              rememberCodexSessionResponseId(codexSessionStoreKey, upstreamData);
            }

            parsedUsage = parseProxyUsage(upstreamData);
            upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(upstreamData);
            const latency = Date.now() - startTime;
            const failure = detectProxyFailure({ rawText, usage: parsedUsage, downstreamAborted: isDownstreamReplyGone(reply) });
	            if (failure) {
	              // 限流是容量状态：退亲和会把重试赶到别的站，见 chatSurface 同一判断。
	              if (buildProxyFailureDisposition({ status: failure.status, errorText: failure.reason, modelName }).clearSticky) {
	                clearSurfaceChannelAffinity({
	                  stickySessionKey,
	                  selected,
	                  requestedModel,
	                  downstreamApiKeyId,
	                });
	              }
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
                upstreamHeaders: upstream.headers,
	              rateLimitWaitMs: minuteRateLimitWaitedMs,
});
	              if (await continueAttemptOrTerminate({
	                selected,
	                failureOutcome,
	                status: failure.status,
	                reason: failure.reason,
	                retryAfterMs: parseUpstreamRetryHint(upstream.headers).retryAfterMs,
finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(failure.status, failure.reason),
	                upstreamPath: successfulUpstreamPath,
	              }) === 'retried') continue;
	              return reply;
            }

            const streamResult = streamSession.consumeUpstreamFinalPayload(upstreamData, rawText, streamResponse);
	            if (streamResult.status === 'failed') {
	              if (await failStreamAttempt(streamResult.errorMessage, latency) === 'retried') continue;
	              return reply;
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
            requestedModel,
            downstreamApiKeyId,
          });
	            return;
	          }

          let replayReader: ReturnType<typeof createSingleChunkStreamReader> | null = null;
          if (websocketTransportRequest) {
            const rawText = await readRuntimeResponseText(upstream, bodyReadGuards);
            if (looksLikeResponsesSseText(rawText)) {
              try {
                const collectedPayload = collectResponsesFinalPayloadFromSseText(rawText, modelName).payload;
                upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(collectedPayload);
                parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(collectedPayload));
                const createdPayload = {
                  ...collectedPayload,
                  status: 'in_progress',
                  output: [],
                  output_text: '',
                };
                const terminalEventType = String(collectedPayload.status || '').trim().toLowerCase() === 'incomplete'
                  ? 'response.incomplete'
                  : 'response.completed';
                writeLines([
                  `event: response.created\ndata: ${JSON.stringify({ type: 'response.created', response: createdPayload })}\n\n`,
                  `event: ${terminalEventType}\ndata: ${JSON.stringify({ type: terminalEventType, response: collectedPayload })}\n\n`,
                  'data: [DONE]\n\n',
                ]);
                if (codexSessionStoreKey) {
                  rememberCodexSessionResponseId(codexSessionStoreKey, collectedPayload);
                }
                {
                  const rest = redaction?.stream().finish();
                  if (rest) reply.raw.write(rest);
                }
                reply.raw.end();
                const latency = Date.now() - startTime;
                await finalizeStreamSuccess(
                  parsedUsage,
                  latency,
                  debugTrace?.options.captureStreamChunks ? rawText : collectedPayload,
                  upstreamUsagePresent,
                );
                bindSurfaceStickyChannel({
            stickySessionKey,
            selected,
            requestedModel,
            downstreamApiKeyId,
          });
                return;
              } catch {
                // Fall through to the generic stream session for response.failed/error terminals.
              }

              const streamResult = await streamSession.run(
                createSingleChunkStreamReader(rawText),
                streamResponse,
              );
              const latency = Date.now() - startTime;
              if (streamResult.status === 'failed') {
                if (await failStreamAttempt(streamResult.errorMessage, latency) === 'retried') continue;
                return reply;
              }

              await finalizeStreamSuccess(
                parsedUsage,
                latency,
                debugTrace?.options.captureStreamChunks ? rawText : { stream: true, usage: parsedUsage },
                upstreamUsagePresent,
              );
              return;
            }

            replayReader = createSingleChunkStreamReader(rawText);
          }

          const upstreamReader = replayReader ?? getRuntimeResponseReader(upstream);
          const baseReader = String(selected.site.platform || '').trim().toLowerCase() === 'gemini-cli' && upstreamReader
            ? createGeminiCliStreamReader(upstreamReader)
            : upstreamReader;
          let rawText = '';
          const decoder = new TextDecoder();
          const reader = baseReader
            ? createIdleGuardedStreamReader({
              reader: baseReader,
              timeoutMs: resolveProxyStreamIdleTimeoutMs(),
              onChunk: (value) => {
                rawText += decoder.decode(value, { stream: true });
              },
            })
            : baseReader;
          const unwireStreamCancel = wireStreamCancelOnClientDisconnect(
            reply,
            () => (reader ? () => reader.cancel('client disconnected') : null),
          );
          const streamResult = await streamSession.run(reader, streamResponse);
          unwireStreamCancel();
          rawText += decoder.decode();

          const latency = Date.now() - startTime;
	          if (streamResult.status === 'failed') {
	            if (await failStreamAttempt(streamResult.errorMessage, latency) === 'retried') continue;
	            return reply;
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
            requestedModel,
            downstreamApiKeyId,
          });
	          return;
	        }

        const upstreamContentType = (upstream.headers.get('content-type') || '').toLowerCase();
        let rawText = '';
        let upstreamData: unknown;
        if (
          upstreamContentType.includes('text/event-stream')
          && (
            successfulUpstreamPath.endsWith('/responses')
            || successfulUpstreamPath.endsWith('/responses/compact')
          )
        ) {
          const collected = await collectResponsesFinalPayloadFromSse(upstream, modelName, bodyReadGuards);
          rawText = collected.rawText;
          upstreamData = collected.payload;
        } else {
          rawText = await readRuntimeResponseText(upstream, bodyReadGuards);
          if (looksLikeResponsesSseText(rawText)) {
            upstreamData = collectResponsesFinalPayloadFromSseText(rawText, modelName).payload;
          } else {
            upstreamData = rawText;
            try {
              upstreamData = JSON.parse(rawText);
            } catch {
              upstreamData = rawText;
            }
          }
        }
        if (String(selected.site.platform || '').trim().toLowerCase() === 'gemini-cli') {
          upstreamData = unwrapGeminiCliPayload(upstreamData);
        }
        if (codexSessionStoreKey) {
          rememberCodexSessionResponseId(codexSessionStoreKey, upstreamData);
        }
        const latency = Date.now() - startTime;
        const parsedUsage = parseProxyUsage(upstreamData);
        const upstreamUsagePresent = hasProxyUsagePayload(upstreamData);
        const failure = detectProxyFailure({ rawText, usage: parsedUsage, downstreamAborted: isDownstreamReplyGone(reply) });
	        if (failure) {
	          if (buildProxyFailureDisposition({ status: failure.status, errorText: failure.reason, modelName }).clearSticky) {
	            clearSurfaceChannelAffinity({
	              stickySessionKey,
	              selected,
	              requestedModel,
	              downstreamApiKeyId,
	            });
	          }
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
            upstreamHeaders: upstream.headers,
	          rateLimitWaitMs: minuteRateLimitWaitedMs,
});
	          if (await continueAttemptOrTerminate({
	            selected,
	            failureOutcome,
	            status: failure.status,
	            reason: failure.reason,
	            retryAfterMs: parseUpstreamRetryHint(upstream.headers).retryAfterMs,
finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(failure.status, failure.reason),
	            upstreamPath: successfulUpstreamPath,
	          }) === 'retried') continue;
	          return reply;
        }
        const normalized = openAiResponsesTransformer.transformFinalResponse(
          upstreamData,
          modelName,
          rawText,
        );
        const downstreamData = openAiResponsesTransformer.outbound.serializeFinal({
          upstreamPayload: upstreamData,
          normalized,
          usage: parsedUsage,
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
            requestedModel,
            downstreamApiKeyId,
          });
	        return reply.send(redaction ? redaction.restoreBody(downstreamData) : downstreamData);
	      } catch (err: any) {
	        clearSurfaceStickyChannel({
            stickySessionKey,
            selected,
            requestedModel,
            downstreamApiKeyId,
          });
            // A downstream client that closed the connection mid-stream is not
            // an upstream failure: do not alert or record a 502 proxy log.
            if (isClientDisconnectError(err)) {
              console.warn(`[proxy/responses] client disconnected before completion: ${err?.message || 'client disconnect'}`);
              return;
            }
            if (err?.redactionBlocked === true) {
              const kind = typeof err?.kind === 'string' ? err.kind : '';
              const payload = {
                error: {
                  message: 'privacy masking blocked this request',
                  type: 'privacy_masking_blocked',
                  kind,
                },
              };
              await finalizeDebugFailure(503, payload, null);
              sendReplyIfWritable(reply, 503, payload);
              return reply;
            }
            // Failure invalidates last-success affinity for this channel.
            proxyChannelCoordinator.clearLastSuccessChannel({
              requestedModel,
              downstreamApiKeyId,
              channelId: selected.channel.id,
            });
          const endpointFailureStatus = typeof err?.status === 'number' ? err.status : null;
          const isSiteApiEndpointFailure = (
            err instanceof SiteApiEndpointRequestError
            || err?.name === 'SiteApiEndpointRequestError'
            || err?.siteApiEndpointUpstreamFailure === true
            || (endpointFailureStatus !== null && endpointFailureStatus >= 500)
          );
          if (isSiteApiEndpointFailure) {
            const failureOutcome = await failureToolkit.handleUpstreamFailure({
              selected,
            requestedModel,
          modelName,
          status: endpointFailureStatus || 502,
          errText: err?.message || 'unknown error',
          rawErrText: err?.rawErrText || err?.message || 'unknown error',
          isStream,
          latencyMs: Date.now() - startTime,
          retryCount,
          // 重置提示只能靠错误对象带过来：响应头在这一层已经没了。
          rateLimitWaitMs: minuteRateLimitWaitedMs,
        });
            if (await continueAttemptOrTerminate({
              selected,
              failureOutcome,
              status: endpointFailureStatus || 502,
              reason: err?.message || null,
              retryAfterMs: typeof err?.retryAfterMs === 'number' ? err.retryAfterMs : null,
              retryFailureReason: err?.message || 'unknown error',
              finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(endpointFailureStatus || 502, err?.message || 'unknown error'),
              upstreamPath: null,
            }) === 'retried') continue;
            return reply;
          }
	        const failureOutcome = await failureToolkit.handleExecutionError({
	          selected,
            requestedModel,
            modelName,
            errorMessage: err?.message || 'network failure',
            isStream,
            latencyMs: Date.now() - startTime,
            retryCount,
          });
          if (await continueAttemptOrTerminate({
            selected,
            failureOutcome,
            status: 502,
            reason: err?.message || null,
            finalizeTerminalRetry: () => finalizeRetryAsExecutionFailure(err?.message || 'network failure'),
            upstreamPath: null,
            rememberFailure: false,
          }) === 'retried') continue;
          return reply;
	      } finally {
	        channelLease.release();
	        // A hijacked SSE response that fails before any terminal write (idle
	        // timeout, parse error, upstream abort) would otherwise never end:
	        // real clients hang on the open 200 and app.inject() callers (the
	        // websocket transport) never resolve. Only touch a reply that is
	        // already committed — an untouched one is still Fastify's to send.
	        if (isFastifyReplyCommitted(reply)) {
	          endRawReplyQuietly(reply);
	        }
	      }
	    }
}
