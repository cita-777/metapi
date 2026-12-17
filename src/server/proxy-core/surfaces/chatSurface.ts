import { TextDecoder } from 'node:util';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { config, resolveProxyStreamIdleTimeoutMs } from '../../config.js';
import { countAssistantTurns, resolveRequestContextRequirement } from '../../shared/requestContextEstimate.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { reportProxyAllFailed } from '../../services/alertService.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { type DownstreamFormat } from '../../transformers/shared/normalized.js';
import { promoteRequiredEndpointCandidateAfterProtocolError } from '../../transformers/shared/endpointCompatibility.js';

import { shouldForceResponsesUpstreamStream } from '../capabilities/responsesCompact.js';
import {buildUpstreamEndpointRequest, resolveUpstreamEndpointCandidates} from '../../services/upstreamEndpointRuntime.js';
import {
  getUpstreamEndpointRuntimeStateSnapshot,
  recordUpstreamEndpointFailure,
  recordUpstreamEndpointSuccess,
} from '../../services/upstreamEndpointRuntimeMemory.js';
import {
  ensureModelAllowedForDownstreamKey,
  getDownstreamRoutingPolicy,
  recordDownstreamCostUsage,
} from '../../services/downstreamPolicyRequest.js';
import {executeEndpointFlow} from '../orchestration/endpointFlow.js';
import { createRedactionSession } from '../redactionRuntime.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import {
  clampBuiltBodyToEffortCeiling,
  isEffortRejectionRetryable,
  isThinkingPassbackRetryable,
  recoverForEffortRejection,
  recoverForThinkingPassback,
} from './effortRecovery.js';
import { readReasoningEffortFromBody } from '../../services/reasoningEffort.js';
import { openAiChatTransformer } from '../../transformers/openai/chat/index.js';
import { anthropicMessagesTransformer } from '../../transformers/anthropic/messages/index.js';
import { shouldPreferResponsesForAnthropicContinuation } from '../../transformers/anthropic/messages/compatibility.js';
import { getProxyAuthContext, getProxyResourceOwner } from '../../middleware/auth.js';
import {
  ProxyInputFileResolutionError,
  resolveOpenAiBodyInputFiles,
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
import { summarizeConversationFileInputsInOpenAiBody } from '../capabilities/conversationFileCapabilities.js';
import { getObservedResponseMeta } from '../firstByteTimeout.js';
import { createIdleGuardedStreamReader } from '../streamIdleTimeout.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../executors/types.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import {
  getProxyMaxChannelRetries,
} from '../../services/proxyChannelRetry.js';
import { resolveSurfaceFirstByteWindowMs } from '../surfaceFirstByteWindow.js';
import { buildProxyFailureDisposition, isMinuteRateLimitFailure } from '../../services/siteFailureClassification.js';
import { parseUpstreamRetryHint } from '../../services/upstreamRetryAfter.js';
import { shouldAbortSameSiteEndpointFallback, resolveFailoverBackoffMs, sleepMs, canRetryInPlaceForRecoveringFailure, isRecoveringTransientFailure, shouldGraceRetryInPlaceOnce, shouldInPlaceRetryEmptyContentOnce, resolveMinuteRateLimitRetryWaitMs, MINUTE_RATE_LIMIT_MAX_WAIT_MS } from '../../services/proxyRetryPolicy.js';
import { setRequestTraceIdHeader, resolveRequestTraceId } from '../../services/requestTraceId.js';
import { applyOpenAiServiceTierPolicy } from '../serviceTierPolicy.js';
import { maybeHandleWebSearchOnlySimulation } from '../webSearchSimulation.js';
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
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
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
import {
  resolveNoChannelFailure,
  canRetryChannelSelection,
  getTesterForcedChannelId,
  resolveProxyFailoverLimits,
} from '../channelSelection.js';
import {buildOpenAiFinalFromGeminiNativePayload, buildOpenAiStreamLinesFromGeminiNativeSse, deriveCodexSessionCacheKey, finalizeRetryAsExecutionFailure, finalizeRetryAsUpstreamFailure, isGeminiNativeRuntimePath} from './chatSurfaceHelpers.js';
import { canFailoverToNextChannel, isClientDisconnectError, isDownstreamReplyGone, isFastifyReplyCommitted, sendReplyIfWritable } from '../replySafety.js';
import { proxyChannelCoordinator } from '../../services/proxyChannelCoordinator.js';

export async function handleChatSurfaceRequest(
  request: FastifyRequest,
  reply: FastifyReply,
  downstreamFormat: DownstreamFormat,
) {
  const downstreamTransformer = downstreamFormat === 'claude'
    ? anthropicMessagesTransformer
    : openAiChatTransformer;
  const downstreamPath = downstreamFormat === 'claude' ? '/v1/messages' : '/v1/chat/completions';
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
  const downstreamPolicy = getDownstreamRoutingPolicy(request);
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
  const codexSessionCacheKey = deriveCodexSessionCacheKey({
    downstreamFormat,
    body: downstreamFormat === 'claude' ? claudeOriginalBody : request.body,
    requestedModel,
    proxyToken: getProxyAuthContext(request)?.token || null,
  });
  const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
  // Context-aware routing requirement for this request: estimated input +
  // requested output budget + safety margin (walked from the downstream body).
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
    warningScope: 'chat',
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
  const requestStartedAtMs = Date.now();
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
      // best-effort site short-circuit; channel-level exclude still applies
    }
  };

    let retryCount = 0;
    // Tracks whether every failed attempt so far was a transient-recovering
    // failure (403 block / 429 / 5xx). When the failover budget is exhausted
    // but every site was merely rate-limited/edge-blocked, one final retry
    // after the backoff window — re-selecting from the full pool so the
    // previously-working channel can be picked again — often recovers the
    // request instead of failing fast.
    let allFailuresRecovering = true;
    let recoveryPass = false;
    // In-place retry: when the failover budget is exhausted but the failure is
    // transient-recovering (403/429/5xx), retry the SAME channel once after the
    // backoff window. Skipping re-selection matters: the channel was just
    // pushed into excludeChannelIds and tokenRouter failure cooldown, so a
    // re-select would never pick it — defeating the recovery.
    let inPlaceRetryChannel: Awaited<ReturnType<typeof tokenRouter.selectChannel>> = null;
    // Hard cap on loop iterations (attempts + recovery pass) as a failsafe
    // against any unforeseen retry loop; the normal budget/recovery logic
    // already terminates well below this.
    let loopGuard = 0;
    const LOOP_GUARD_MAX = 16;
    // Grace-window in-place retries are bounded to ONE per request: a WAF
    // block that survives the first grace retry is unlikely to clear within
    // the same window, so a second same-channel retry only burns time that
    // a different channel could use.
    let graceRetriedOnce = false;
    // 空内容（含 pure-thinking 截断）：同站同账号原地重试一次，失败才切站。
    let emptyContentRetriedOnce = false;
    // 分钟级限流：同渠道等窗口后重发一次。上游设置了站点级 RPM/TPM，
    // 一超限就换站等于把一个能用的站点让给几秒后的同类请求。
    let minuteRateLimitRetriedOnce = false;
    let minuteRateLimitWaitedMs = 0;
    // 本轮的渠道租约：限流等待前要先交回槽位，交给下一个等待者。
    let currentChannelLease: { release(): void } | null = null;
    const releaseCurrentLease = () => {
      currentChannelLease?.release();
      currentChannelLease = null;
    };
    const lastRetryFailure = {
      current: null as ReturnType<typeof finalizeRetryAsUpstreamFailure> | null,
    };
    // Non-SSE bodies are read whole. Without a deadline, an upstream that
    // emits a partial body and stalls holds the request until the client's
    // own patience runs out (the same stall the SSE idle guard already
    // covers). Abort when the downstream is gone so nobody reads a dead
    // request. Budgets follow the stream idle window (proxyFirstByteTimeoutSec).
    const bodyReadGuards = {
      idleTimeoutMs: resolveProxyStreamIdleTimeoutMs(),
      signal: wireReplyGoneAbortSignal(reply),
    };

    /**
     * Decide what to do after a failed attempt — one place for every failure
     * shape, including failures the stream session itself detected after the
     * upstream answered 200 (`Upstream returned empty content`, mid-stream
     * protocol errors).
     *
     * Stream failures used to be terminal for the whole request:
     * `recordStreamFailure` logged the row (carrying the upstream's 200),
     * replied 502, and the remaining channels on the route were never tried —
     * observed on a route with three eligible channels that burned exactly one
     * and failed with retry_count=0. Nothing had been written downstream in that
     * case, so the request can fail over exactly like a transport-level failure;
     * `canFailoverToNextChannel` still refuses once SSE headers are committed,
     * which is the only case where the failure genuinely cannot be retried.
     *
     * Returns 'retried' when the caller should `continue` the attempt loop (all
     * bookkeeping, including retryCount, happens here) and 'terminal' when the
     * failure was final — the error response has already been sent.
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
      /** Text memoised for the terminal fallback; defaults to `reason`. */
      retryFailureReason?: string;
      /** Upstream reset hint for this failure (Retry-After / ratelimit-reset). */
      retryAfterMs?: number | null;
      /**
       * Set when the upstream rejected for a full per-minute bucket (HTTP 502 on
       * some relays). Carried explicitly: the status alone would classify this as
       * a transient 5xx and spend a failover candidate instead of waiting.
       */
      upstreamBucketRateLimited?: boolean;
      /**
       * Which terminal shape the retry memo should use. Upstream failures are
       * mapped through the site protocol profile; execution failures keep the
       * raw "network failure" wording.
       */
      retryFailureKind?: 'upstream' | 'execution';
      finalizeTerminalRetry: () =>
        | ReturnType<typeof finalizeRetryAsUpstreamFailure>
        | ReturnType<typeof finalizeRetryAsExecutionFailure>;
      upstreamPath: string | null;
    }): Promise<'retried' | 'terminal'> => {
      // A bucket-limited retry is a dedicated slot: it neither waits for the
      // failover budget to run out nor consumes a candidate.
      const minuteRateLimitSlot = args.upstreamBucketRateLimited === true && !minuteRateLimitRetriedOnce;
      const inPlaceRecoveringRetry = !canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })
        && canRetryInPlaceForRecoveringFailure(retryCount, args.status, args.reason, config.proxyFailoverBackoffMs);
      const terminalFailureOutcome = args.failureOutcome.action === 'retry'
        ? (
          canFailoverToNextChannel(reply)
          && (canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs }) || inPlaceRecoveringRetry || minuteRateLimitSlot || shouldInPlaceRetryEmptyContentOnce(emptyContentRetriedOnce, args.reason))
            ? null
            : args.finalizeTerminalRetry()
        )
        : args.failureOutcome;
      if (!terminalFailureOutcome) {
        if (!isRecoveringTransientFailure(args.status, args.reason)) {
          allFailuresRecovering = false;
        }
        // 分钟级限流：先按上游窗口等待再打同一渠道，不退会话亲和、不算站点故障。
        // 只有一次：等完仍超限说明这个窗口确实满了，交给下面的 failover 兜底。
        // Action alone is not enough: a rate-limited window reuses the ordinary
        // retry action, so the class has to agree before anyone waits.
        if (args.failureOutcome.action === 'retry' && args.failureOutcome.minuteRateLimitRetry === true
          && args.upstreamBucketRateLimited === true) {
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
            // 与同站同模型的其他请求共用窗口；等待期间必须没有渠道租约在手，
            // 所以这里先释放本次 attempt 的 lease 再排队。
            releaseCurrentLease();
            minuteRateLimitWaitedMs += await proxyChannelCoordinator.awaitMinuteRateLimitWindow({
              key: requestKey,
              waitMs,
              budgetMs: MINUTE_RATE_LIMIT_MAX_WAIT_MS - minuteRateLimitWaitedMs,
            });
            return 'retried';
          }
        }
        // Grace window: transient-recovering failures (WAF/429/5xx) often clear
        // within seconds. Stay on the same channel for a configurable grace
        // period before switching, so recovery is observed instead of burning
        // the failover budget on a cascade. Bounded to ONE in-place retry.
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
          lastRetryFailure.current = args.retryFailureKind === 'execution'
            ? finalizeRetryAsExecutionFailure(args.retryFailureReason ?? 'network failure')
            : finalizeRetryAsUpstreamFailure(args.status, args.retryFailureReason ?? args.reason ?? 'unknown error');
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

  while (true) {
    if (++loopGuard > LOOP_GUARD_MAX) {
      console.error(`[proxy/chat] attempt loop exceeded LOOP_GUARD_MAX (${LOOP_GUARD_MAX}); failing request.`);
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
          // The last-success channel just failed in the transient burst, so it
          // is still inside its failure backoff. Clear the cooldown so the
          // recovery hop can actually retry it — otherwise selectPreferredChannel
          // (and the balanced-v2 fallback) both skip it and the recovery pass
          // degenerates into another weighted re-select of already-failed sites.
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
        await finalizeDebugFailure(terminalFailure.status, terminalFailure.payload, null);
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
      ),
    ];
    const endpointRuntimeContext = {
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
        isCodexSite,
        wantsContinuationAwareResponses,
      },
    });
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
        const bodyForEndpoint = endpoint === 'responses'
          ? (() => {
            const policyResult = applyOpenAiServiceTierPolicy({
              body: resolvedOpenAiBody,
              context: {
                requestedModel,
                actualModel: modelName,
                sitePlatform: selected.site.platform,
              },
              rules: config.openAiServiceTierRules,
            });
            if (!policyResult.ok) {
              const error = new SiteApiEndpointRequestError(policyResult.payload.error.message, {
                status: policyResult.statusCode,
                rawErrText: JSON.stringify(policyResult.payload),
              });
              (error as SiteApiEndpointRequestError & { serviceTierBlocked?: boolean }).serviceTierBlocked = true;
              throw error;
            }
            return policyResult.body;
          })()
          : resolvedOpenAiBody;
        const endpointRequest = buildUpstreamEndpointRequest({
          endpoint,
          modelName,
          stream: upstreamStream,
          tokenValue: selected.tokenValue,
          sitePlatform: selected.site.platform,
          siteUrl: siteApiBaseUrl,
          openaiBody: bodyForEndpoint,
          downstreamFormat,
          claudeOriginalBody,
          forceNormalizeClaudeBody: options.forceNormalizeClaudeBody,
          downstreamHeaders: request.headers as Record<string, unknown>,
          codexSessionCacheKey,
        });
        const builtBody = endpointRequest.body as Record<string, unknown>;
        // A relay that already told us a value is not in its ladder must not be
        // sent that value again — clamp the built body to the ceiling learned
        // for this site + protocol (see siteReasoningEffortCapabilityService).
        clampBuiltBodyToEffortCeiling(builtBody, selected.site.id, endpoint);
        return {
          endpoint,
          path: endpointRequest.path,
          headers: endpointRequest.headers,
          body: builtBody,
          runtime: endpointRequest.runtime,
        };
      };
      const dispatchRequest = createSurfaceDispatchRequest({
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
      });
      const tryRecover = async (ctx: Parameters<NonNullable<typeof endpointStrategy.tryRecover>>[0]) => {
        return endpointStrategy.tryRecover(ctx);
      };
      const debugAttemptBase = reserveSurfaceProxyDebugAttemptBase(debugTrace, endpointCandidates.length);
      // Per-site first-byte window. The estimator reads the survival curve of
      // raw attempts (successes + censored timeouts) and minimises time per
      // usable answer, so it tracks peak-hour drift without a multiplier guess
      // and can never exceed the configured ceiling. Fewer than
      // FIRST_BYTE_WINDOW_MIN_SAMPLES attempts -> fall back to the EWMA rule.
      // One decision for every surface: the window belongs to the upstream
      // (site + model + stream shape), not to the protocol the client spoke.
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
        disableCrossProtocolFallback: config.disableCrossProtocolFallback,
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
        // accepts. onAttemptFailure just downgraded the shared body, so
        // redispach the SAME endpoint on this channel immediately instead of
        // cascading elsewhere with a value other relays may also refuse.
        shouldRetryInPlace: (ctx) => isEffortRejectionRetryable(
          ctx.response.status,
          ctx.rawErrText || ctx.errText,
          readReasoningEffortFromBody(ctx.request?.body),
        ) || isThinkingPassbackRetryable(ctx.response.status, ctx.rawErrText || ctx.errText),
        onAttemptFailure: async (ctx) => {
          // A 400 that names the effort means the value we forwarded is not in
          // this upstream's accepted ladder: relays that only take
          // low/medium/high reject `max`, and the Anthropic messages conversion
          // rejects `xhigh`. Step the value down one rung so the NEXT attempt
          // (the in-place retry, or the failover retry) can complete, instead
          // of replaying the same rejected body against every channel. Only a
          // rejection downgrades — the first attempt always sends exactly what
          // the client asked for. Shared logic lives in effortRecovery.ts so
          // the chat/messages/responses surfaces behave identically.
          recoverForEffortRejection({
            status: ctx.response.status,
            errText: ctx.rawErrText || ctx.errText,
            siteId: selected.site.id,
            endpoint: ctx.request.endpoint,
            bodies: [resolvedOpenAiBody],
            // The relay judged the FINAL outbound body (overrides merged);
            // learning must use its effort, not the source's client value.
            rejectedBody: ctx.request.body,
          });
          // Prior-turn thinking cannot be echoed by an OpenAI-shaped client, so
          // the same 400 follows every channel and every face. Continue without
          // thinking instead: the retry keeps the channel and the face.
          recoverForThinkingPassback({
            status: ctx.response.status,
            errText: ctx.rawErrText || ctx.errText,
            bodies: [resolvedOpenAiBody],
            rejectedBody: ctx.request.body,
          });
          const thinkingPassback = isThinkingPassbackRetryable(
            ctx.response.status,
            ctx.rawErrText || ctx.errText,
          );
          const memoryWrite = thinkingPassback ? null : recordUpstreamEndpointFailure({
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
          const memoryWrite = recordUpstreamEndpointSuccess({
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
    let startTime = Date.now();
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
      clientKind: downstreamFormat,
    });

    try {
      const endpointResult = await runWithSiteApiEndpointPool(selected.site, async (target) => {
        const result = await executeEndpointResultForSiteApiBaseUrl(target.baseUrl);
        if (!result.ok) {
          const upstreamFailure = new SiteApiEndpointRequestError(result.errText || 'unknown error', {
            status: result.status || 502,
            rawErrText: result.rawErrText || result.errText || 'unknown error',
            retryAfterMs: result.retryAfterMs ?? null,
          }) as SiteApiEndpointRequestError & { siteApiEndpointUpstreamFailure?: boolean; upstreamBucketRateLimited?: boolean };
          upstreamFailure.siteApiEndpointUpstreamFailure = true;
          // The 502 status would read as a transient 5xx; only the text says this
          // is a full per-minute bucket the same channel can serve after a wait.
          upstreamFailure.upstreamBucketRateLimited = isMinuteRateLimitFailure({
            status: result.status || 502,
            errorText: result.rawErrText || result.errText || '',
          });
          throw upstreamFailure;
        }
        return result;
      });

      const upstream = endpointResult.upstream;
      const successfulUpstreamPath = endpointResult.upstreamPath;
      const firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;

      if (isStream) {
        const upstreamContentType = (upstream.headers.get('content-type') || '').toLowerCase();
        let streamStarted = false;
        const startSseResponse = () => {
          if (streamStarted) return;
          // Never re-open SSE headers once the raw response is committed
          // (previous channel attempt may have already hijacked).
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

        let parsedUsage: ReturnType<typeof parseProxyUsage> = {
          promptTokens: 0,
          completionTokens: 0,
          totalTokens: 0,
          cacheReadTokens: 0,
          cacheCreationTokens: 0,
          promptTokensIncludeCache: null,
          reasoningTokens: 0,
        };
        let upstreamUsagePresent = false;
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

        // The three stream failure branches below all synthesise the same
        // 502 verdict from a session error and feed the same attempt context
        // to the failure toolkit; keep one copy so the args cannot drift.
        const handleStreamFailure = async (reason: string, latency: number) =>
          failureToolkit.handleDetectedFailure({
            selected,
            requestedModel,
            modelName,
            failure: { status: 502, reason },
            isStream: true,
            firstByteLatencyMs,
            latencyMs: latency,
            retryCount,
            promptTokens: parsedUsage.promptTokens,
            completionTokens: parsedUsage.completionTokens,
            totalTokens: parsedUsage.totalTokens,
            upstreamPath: successfulUpstreamPath,
            upstreamHeaders: upstream.headers,
          });

        const writeOut = (chunk: string) => {
          const restorer = redaction?.stream();
          reply.raw.write(restorer ? restorer.push(chunk) : chunk);
        };
        const writeLines = (lines: string[]) => {
          startSseResponse();
          for (const line of lines) {
            writeOut(line);
          }
        };
        const streamResponse = {
          end() {
            if (streamStarted) {
              const rest = redaction?.stream().finish();
              if (rest) reply.raw.write(rest);
              reply.raw.end();
            }
          },
        };
        const streamSession = openAiChatTransformer.proxyStream.createSession({
          downstreamFormat,
          modelName,
          successfulUpstreamPath,
          onParsedPayload: (payload) => {
            if (payload && typeof payload === 'object') {
              upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(payload);
              parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(payload));
            }
          },
          writeLines,
          writeRaw: (chunk) => {
            startSseResponse();
            writeOut(chunk);
          },
        });
        let rawText = '';
        if (isGeminiNativeRuntimePath(successfulUpstreamPath)) {
          rawText = await readRuntimeResponseText(upstream, bodyReadGuards);
          const bridged = buildOpenAiStreamLinesFromGeminiNativeSse(
            rawText,
            modelName,
          );
          upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(bridged.finalPayload);
          parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(bridged.finalPayload));
          writeLines(bridged.lines);
          streamResponse.end();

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
            requestedModel,
            downstreamApiKeyId,
          });
          return;
        }
        if (!upstreamContentType.includes('text/event-stream')) {
          const fallbackText = await readRuntimeResponseText(upstream, bodyReadGuards);
          rawText = fallbackText;
          if (looksLikeResponsesSseText(fallbackText)) {
            const streamResult = await streamSession.run(
              createSingleChunkStreamReader(fallbackText),
              streamResponse,
            );
            const latency = Date.now() - startTime;
            if (streamResult.status === 'failed') {
              clearSurfaceChannelAffinity({
                stickySessionKey,
                selected,
                requestedModel,
                downstreamApiKeyId,
              });
              const failureReason = streamResult.errorMessage || 'stream processing failed';
              const failureOutcome = await handleStreamFailure(failureReason, latency);
              if (await continueAttemptOrTerminate({
                selected,
                failureOutcome,
                status: 502,
                reason: failureReason,
                finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(502, failureReason),
                upstreamPath: successfulUpstreamPath,
              }) === 'retried') continue;
              return reply;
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
            requestedModel,
            downstreamApiKeyId,
          });
            return;
          }
          let fallbackData: unknown = null;
          try {
            fallbackData = JSON.parse(fallbackText);
          } catch {
            fallbackData = fallbackText;
          }
          if (String(selected.site.platform || '').trim().toLowerCase() === 'gemini-cli') {
            fallbackData = unwrapGeminiCliPayload(fallbackData);
          }
          upstreamUsagePresent = upstreamUsagePresent || hasProxyUsagePayload(fallbackData);
          parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(fallbackData));
          const latency = Date.now() - startTime;
          const failure = detectProxyFailure({ rawText, usage: parsedUsage, downstreamAborted: isDownstreamReplyGone(reply) });
          if (failure) {
            clearSurfaceChannelAffinity({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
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
              upstreamHeaders: upstream.headers,
            });
            if (await continueAttemptOrTerminate({
              selected,
              failureOutcome,
              status: failure.status,
              reason: failure.reason,
              finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(failure.status, failure.reason),
              upstreamPath: successfulUpstreamPath,
            }) === 'retried') continue;
            return reply;
          }

          const streamResult = streamSession.consumeUpstreamFinalPayload(fallbackData, fallbackText, streamResponse);
          if (streamResult.status === 'failed') {
            clearSurfaceChannelAffinity({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
            });
            const failureReason = streamResult.errorMessage || 'stream processing failed';
            const failureOutcome = await handleStreamFailure(failureReason, latency);
            if (await continueAttemptOrTerminate({
              selected,
              failureOutcome,
              status: 502,
              reason: failureReason,
              finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(502, failureReason),
              upstreamPath: successfulUpstreamPath,
            }) === 'retried') continue;
            return reply;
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
            requestedModel,
            downstreamApiKeyId,
          });
          return;
        } else {
          const upstreamReader = getRuntimeResponseReader(upstream);
          const baseReader = String(selected.site.platform || '').trim().toLowerCase() === 'gemini-cli' && upstreamReader
            ? createGeminiCliStreamReader(upstreamReader)
            : upstreamReader;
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
          // A 200 + text/event-stream whose events were all unforwardable
          // (empty body, keepalive-only) leaves the reply uncommitted — the
          // lazy SSE start never ran. Treat it as a failed stream: otherwise
          // the client hangs on an empty 200 while the log claims success.
          const streamCommitted = isFastifyReplyCommitted(reply);
          if (streamResult.status === 'failed' || !streamCommitted) {
            clearSurfaceChannelAffinity({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
            });
            const failureReason = streamResult.status === 'failed'
              ? (streamResult.errorMessage || 'stream processing failed')
              : 'upstream returned an empty event stream';
            const failureOutcome = await handleStreamFailure(failureReason, latency);
            if (await continueAttemptOrTerminate({
              selected,
              failureOutcome,
              status: 502,
              reason: failureReason,
              finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(502, failureReason),
              upstreamPath: successfulUpstreamPath,
            }) === 'retried') continue;
            return reply;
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
            requestedModel,
            downstreamApiKeyId,
          });
        return;
      }

      const upstreamContentType = (upstream.headers.get('content-type') || '').toLowerCase();
      let rawText = '';
      let upstreamData: unknown;
      if (upstreamContentType.includes('text/event-stream') && successfulUpstreamPath.endsWith('/responses')) {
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

      const latency = Date.now() - startTime;
      const parsedUsage = parseProxyUsage(upstreamData);
      const upstreamUsagePresent = hasProxyUsagePayload(upstreamData);
      const failure = detectProxyFailure({ rawText, usage: parsedUsage, downstreamAborted: isDownstreamReplyGone(reply) });
      if (failure) {
        // 限流是按窗口恢复的容量状态：这里清亲和会把下一次重试赶到别的站，
        // 正好丢掉唯一还有额度的那个渠道。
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
      const normalizedFinal = isGeminiNativeRuntimePath(successfulUpstreamPath)
        ? buildOpenAiFinalFromGeminiNativePayload(upstreamData, modelName, rawText)
        : downstreamTransformer.transformFinalResponse(upstreamData, modelName, rawText);
      const downstreamResponse = downstreamTransformer.serializeFinalResponse(normalizedFinal, parsedUsage);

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
            requestedModel,
            downstreamApiKeyId,
          });

      return reply.send(redaction ? redaction.restoreBody(downstreamResponse) : downstreamResponse);
    } catch (err: any) {
      clearSurfaceStickyChannel({
            stickySessionKey,
            selected,
            requestedModel,
            downstreamApiKeyId,
          });
      // A downstream client that closed the connection mid-stream is not an
      // upstream failure: do not alert, do not record a 502 proxy log, and do
      // not attempt to send a 500 (the response is already committed).
      if (isClientDisconnectError(err)) {
        console.warn(`[proxy/chat] client disconnected before completion: ${err?.message || 'client disconnect'}`);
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
      // Same failure-invalidates-last-success rule as the responses surface:
      // an execution error (transport / site endpoint failure) that escapes the
      // detected-failure branches must also drop the channel's preferred-hop
      // status, or the model-level anchor re-prefers a channel whose last
      // outcome was a crash once the cooldown expires.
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
              message: err.message || 'service_tier is blocked by policy',
              type: 'invalid_request_error',
            },
          };
        }
        await finalizeDebugFailure(endpointFailureStatus || 400, payload, null);
        sendReplyIfWritable(reply, endpointFailureStatus || 400, payload);
        return reply;
      }
      if (isSiteApiEndpointFailure) {
        const failureOutcome = await failureToolkit.handleUpstreamFailure({
          selected,
            requestedModel,
          modelName,
          status: endpointFailureStatus || 502,
          errText: err.message || 'unknown error',
          rawErrText: err.rawErrText || err.message || 'unknown error',
          isStream,
          latencyMs: Date.now() - startTime,
          retryCount,
          // Reset hint survives the endpoint layer only through the error object.
          upstreamHeaders: null,
          rateLimitWaitMs: minuteRateLimitWaitedMs,
        });
        if (await continueAttemptOrTerminate({
          selected,
          failureOutcome,
          status: endpointFailureStatus || 502,
          reason: err.message || null,
          retryAfterMs: typeof err.retryAfterMs === 'number' ? err.retryAfterMs : null,
          upstreamBucketRateLimited: err.upstreamBucketRateLimited === true,
          retryFailureReason: err.message || 'unknown error',
          finalizeTerminalRetry: () => finalizeRetryAsUpstreamFailure(endpointFailureStatus || 502, err.message || 'unknown error'),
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
        retryFailureReason: err?.message || 'network failure',
        retryFailureKind: 'execution',
        finalizeTerminalRetry: () => finalizeRetryAsExecutionFailure(err?.message || 'network failure'),
        upstreamPath: null,
      }) === 'retried') continue;
      return reply;
      } finally {
        channelLease.release();
      }
    }
}

export { handleClaudeCountTokensSurfaceRequest } from './chatSurfaceCountTokens.js';
