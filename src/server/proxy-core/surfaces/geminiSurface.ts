import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { TextDecoder } from 'node:util';
import { fetch } from 'undici';
import { and, eq } from 'drizzle-orm';
import { config, resolveProxyStreamIdleTimeoutMs } from '../../config.js';
import { db, schema } from '../../db/index.js';
import { formatUtcSqlDateTime } from '../../services/localTimeService.js';
import { parseProxyUsage } from '../../services/proxyUsageParser.js';
import { isModelAllowedByPolicyOrAllowedRoutes } from '../../services/downstreamApiKeyService.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { resolveChannelProxyUrl, withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import * as routeRefreshWorkflow from '../../services/routeRefreshWorkflow.js';
import { getDownstreamRoutingPolicy } from '../../services/downstreamPolicyRequest.js';
import { getProxyAuthContext } from '../../middleware/auth.js';
import { executeEndpointFlow, type BuiltEndpointRequest } from '../orchestration/endpointFlow.js';
import { createRedactionSession } from '../redactionRuntime.js';
import { composeProxyLogMessage, proxyLogFailureLocator } from '../../services/proxyLogMessage.js';
import { setRequestTraceIdHeader, resolveRequestTraceId } from '../../services/requestTraceId.js';
import {
  buildUpstreamEndpointRequest,
  resolveUpstreamEndpointCandidates,
} from '../../services/upstreamEndpointRuntime.js';
import {
  getUpstreamEndpointRuntimeStateSnapshot,
  recordUpstreamEndpointFailure,
  recordUpstreamEndpointSuccess,
} from '../../services/upstreamEndpointRuntimeMemory.js';
import {
  geminiGenerateContentTransformer,
} from '../../transformers/gemini/generate-content/index.js';
import { createChatEndpointStrategy } from '../../transformers/shared/chatEndpointStrategy.js';
import { normalizeUpstreamFinalResponse } from '../../transformers/shared/normalized.js';
import { resolveAntigravityProviderAction } from '../providers/antigravityRuntime.js';
import {
  createGeminiCliStreamReader,
  unwrapGeminiCliPayload,
  wrapGeminiCliRequest,
} from '../../transformers/gemini/generate-content/cliBridge.js';
import { dispatchRuntimeRequest } from '../../services/runtimeDispatch.js';
import { detectDownstreamClientContext, type DownstreamClientContext } from '../downstreamClientContext.js';
import { insertProxyLog } from '../../services/proxyLogStore.js';
import { summarizeConversationFileInputsInOpenAiBody } from '../capabilities/conversationFileCapabilities.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../executors/types.js';
import { relayOpenAiChatSseToGeminiSse } from '../runtime/geminiCompatSseStream.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta, parseLocalFirstByteTimeoutBudgetMs } from '../firstByteTimeout.js';
import { resolveSurfaceFirstByteWindowMs } from '../surfaceFirstByteWindow.js';
import { recordPerformanceShadowAttempt, recordPerformanceShadowSample } from '../../services/performanceShadow.js';
import { createIdleGuardedStreamReader } from '../streamIdleTimeout.js';
import { createSurfaceFailureToolkit, wireStreamCancelOnClientDisconnect, wireReplyGoneAbortSignal, acquireSurfaceChannelLease, bindSurfaceStickyChannel, buildSurfaceChannelBusyMessage, buildSurfaceStickySessionKey, clearSurfaceChannelAffinity, getSurfaceStickyPreferredChannelId, selectSurfaceChannelForAttempt } from './sharedSurface.js';
import {
  getProxyMaxChannelRetries,
} from '../../services/proxyChannelRetry.js';
import { shouldAbortSameSiteEndpointFallback } from '../../services/proxyRetryPolicy.js';
import { shouldRetryChannelForFailure } from '../../services/siteFailureClassification.js';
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
import { canFailoverToNextChannel, isFastifyReplyCommitted, sendReplyIfWritable } from '../replySafety.js';
const GEMINI_MODEL_PROBES = [
  'gemini-2.5-flash',
  'gemini-2.0-flash',
  'gemini-1.5-flash',
  'gemini-pro',
];
const GEMINI_CLI_STATIC_MODELS = [
  { name: 'models/gemini-2.5-pro', displayName: 'Gemini 2.5 Pro' },
  { name: 'models/gemini-2.5-flash', displayName: 'Gemini 2.5 Flash' },
  { name: 'models/gemini-2.5-flash-lite', displayName: 'Gemini 2.5 Flash Lite' },
  { name: 'models/gemini-3-pro-preview', displayName: 'Gemini 3 Pro Preview' },
  { name: 'models/gemini-3.1-pro-preview', displayName: 'Gemini 3.1 Pro Preview' },
  { name: 'models/gemini-3-flash-preview', displayName: 'Gemini 3 Flash Preview' },
  { name: 'models/gemini-3.1-flash-lite-preview', displayName: 'Gemini 3.1 Flash Lite Preview' },
];
const EMPTY_PROXY_USAGE = {
  promptTokens: 0,
  completionTokens: 0,
  totalTokens: 0,
};

function isGeminiCliPlatform(platform: unknown): boolean {
  return String(platform || '').trim().toLowerCase() === 'gemini-cli';
}

function isAntigravityPlatform(platform: unknown): boolean {
  return String(platform || '').trim().toLowerCase() === 'antigravity';
}

function isInternalGeminiPlatform(platform: unknown): boolean {
  return isGeminiCliPlatform(platform) || isAntigravityPlatform(platform);
}

function buildGeminiCliActionPath(input: {
  action: 'generateContent' | 'streamGenerateContent' | 'countTokens';
}) {
  if (input.action === 'countTokens') return '/v1internal:countTokens';
  if (input.action === 'streamGenerateContent') return '/v1internal:streamGenerateContent?alt=sse';
  return '/v1internal:generateContent';
}

function isDirectGeminiFamilyPlatform(platform: unknown): boolean {
  const normalized = String(platform || '').trim().toLowerCase();
  return normalized === 'gemini' || normalized === 'gemini-cli' || normalized === 'antigravity';
}

function omitGeminiCliModelField(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return {};
  const { model: _model, ...rest } = body as Record<string, unknown>;
  return rest;
}

async function selectGeminiChannel(request: FastifyRequest) {
  const policy = getDownstreamRoutingPolicy(request);
  for (const candidate of GEMINI_MODEL_PROBES) {
    const selected = await tokenRouter.selectChannel(candidate, policy);
    if (selected) return selected;
  }
  return null;
}

async function selectNextGeminiProbeChannel(request: FastifyRequest, excludeChannelIds: number[]) {
  const policy = getDownstreamRoutingPolicy(request);
  for (const candidate of GEMINI_MODEL_PROBES) {
    const selected = await tokenRouter.selectNextChannel(candidate, excludeChannelIds, policy);
    if (selected) return selected;
  }
  return null;
}

async function selectPreferredGeminiProbeChannel(
  request: FastifyRequest,
  forcedChannelId: number,
  excludeChannelIds: number[],
) {
  const policy = getDownstreamRoutingPolicy(request);
  for (const candidate of GEMINI_MODEL_PROBES) {
    const selected = await tokenRouter.selectPreferredChannel(
      candidate,
      forcedChannelId,
      policy,
      excludeChannelIds,
    );
    if (selected) return selected;
  }
  return null;
}

function resolveDownstreamPath(request: FastifyRequest): string {
  const rawUrl = request.raw.url || request.url || '';
  const withoutQuery = rawUrl.split('?')[0] || rawUrl;
  return withoutQuery || '/v1beta/models';
}

function resolveUpstreamPath(apiVersion: string, modelActionPath: string): string {
  const normalizedVersion = apiVersion.replace(/^\/+/, '');
  const normalizedAction = modelActionPath.replace(/^\/+/, '');
  return `/${normalizedVersion}/${normalizedAction}`;
}

function hasDownstreamModelRestrictions(policy: { supportedModels?: unknown; allowedRouteIds?: unknown; denyAllWhenEmpty?: unknown }): boolean {
  const supportedModels = Array.isArray(policy.supportedModels) ? policy.supportedModels : [];
  const allowedRouteIds = Array.isArray(policy.allowedRouteIds) ? policy.allowedRouteIds : [];
  return supportedModels.length > 0 || allowedRouteIds.length > 0 || policy.denyAllWhenEmpty === true;
}

function extractGeminiListedModelName(item: unknown): string {
  if (!item || typeof item !== 'object') return '';
  const rawName = typeof (item as { name?: unknown }).name === 'string'
    ? (item as { name: string }).name.trim()
    : '';
  if (!rawName) return '';
  return rawName.startsWith('models/') ? rawName.slice('models/'.length) : rawName;
}

async function filterGeminiListedModelsForPolicy(
  payload: unknown,
  request: FastifyRequest,
): Promise<unknown> {
  if (!payload || typeof payload !== 'object' || !Array.isArray((payload as { models?: unknown[] }).models)) {
    return payload;
  }

  const policy = getDownstreamRoutingPolicy(request);
  if (!hasDownstreamModelRestrictions(policy)) {
    return payload;
  }

  const filteredModels: unknown[] = [];
  for (const item of (payload as { models: unknown[] }).models) {
    const modelName = extractGeminiListedModelName(item);
    if (!modelName) continue;
    if (!await isModelAllowedByPolicyOrAllowedRoutes(modelName, policy)) continue;
    const decision = await tokenRouter.explainSelection?.(modelName, [], policy);
    if (decision && typeof decision.selectedChannelId !== 'number') continue;
    filteredModels.push(item);
  }

  return {
    ...(payload as Record<string, unknown>),
    models: filteredModels,
  };
}

async function readRouteAwareGeminiModels(request: FastifyRequest): Promise<Array<{ name: string; displayName: string }>> {
  const policy = getDownstreamRoutingPolicy(request);
  const rows = await db.select({ modelName: schema.modelAvailability.modelName })
    .from(schema.modelAvailability)
    .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      eq(schema.modelAvailability.available, true),
      eq(schema.accounts.status, 'active'),
      eq(schema.sites.status, 'active'),
    ))
    .all();
  const routeAliases = await db.select({ displayName: schema.tokenRoutes.displayName })
    .from(schema.tokenRoutes)
    .where(eq(schema.tokenRoutes.enabled, true))
    .all();
  const deduped = Array.from(new Set([
    ...rows.map((row: any) => String(row.modelName || '').trim()).filter(Boolean),
    ...routeAliases.map((row: any) => String(row.displayName || '').trim()).filter(Boolean),
  ])).sort();

  const allowed: Array<{ name: string; displayName: string }> = [];
  for (const modelName of deduped) {
    if (!await isModelAllowedByPolicyOrAllowedRoutes(modelName, policy)) continue;
    const decision = await tokenRouter.explainSelection?.(modelName, [], policy);
    if (decision && typeof decision.selectedChannelId !== 'number') continue;
    allowed.push({
      name: `models/${modelName}`,
      displayName: modelName,
    });
  }

  return allowed;
}

async function logProxy(
  selected: any,
  modelRequested: string,
  status: string,
  httpStatus: number,
  latencyMs: number,
  errorMessage: string | null,
  retryCount: number,
  downstreamPath: string,
  upstreamPath: string | null,
  clientContext: DownstreamClientContext | null = null,
  promptTokens = 0,
  completionTokens = 0,
  totalTokens = 0,
  isStream = false,
  firstByteLatencyMs: number | null = null,
  traceId: string | null = null,
) {
  try {
    const createdAt = formatUtcSqlDateTime(new Date());
    const normalizedErrorMessage = composeProxyLogMessage({
      clientKind: clientContext?.clientKind && clientContext.clientKind !== 'generic'
        ? clientContext.clientKind
        : null,
      sessionId: clientContext?.sessionId || null,
      traceHint: clientContext?.traceHint || null,
      traceId,
      downstreamPath,
      ...proxyLogFailureLocator({
        status,
        siteName: selected.site?.name ?? null,
        upstreamStatus: httpStatus,
      }),
      upstreamPath,
      errorMessage,
    });
    await insertProxyLog({
      routeId: selected.channel.routeId,
      channelId: selected.channel.id,
      accountId: selected.account.id,
      modelRequested,
      modelActual: selected.actualModel || modelRequested,
      status,
      httpStatus,
      isStream,
      firstByteLatencyMs,
      latencyMs,
      promptTokens,
      completionTokens,
      totalTokens,
      estimatedCost: 0,
      clientFamily: clientContext?.clientKind || null,
      clientAppId: clientContext?.clientAppId || null,
      clientAppName: clientContext?.clientAppName || null,
      clientConfidence: clientContext?.clientConfidence || null,
      errorMessage: normalizedErrorMessage,
      retryCount,
      createdAt,
    });
    // Feed the SAME window samples the chat/responses surfaces write. Without
    // this the gemini-native door only ever reads from a bucket nothing fills,
    // so it keeps running on the static ceiling — silently, since the estimator
    // just returns null when samples are short.
    const shadowSiteId = Math.trunc(Number(selected?.site?.id ?? 0));
    if (shadowSiteId > 0) {
      const shadowKey = {
        routeId: selected?.channel?.routeId ?? null,
        siteId: shadowSiteId,
        modelName: modelRequested,
        isStream: isStream === true,
      };
      if (status === 'success') {
        recordPerformanceShadowSample({
          key: shadowKey,
          latencyMs,
          firstByteLatencyMs,
          completionTokens,
        });
        recordPerformanceShadowAttempt({
          key: shadowKey,
          outcome: 'success',
          firstByteLatencyMs,
        });
      } else {
        const budgetMs = parseLocalFirstByteTimeoutBudgetMs(normalizedErrorMessage);
        if (budgetMs === null) {
          recordPerformanceShadowAttempt({ key: shadowKey, outcome: 'error' });
        } else {
          recordPerformanceShadowAttempt({ key: shadowKey, outcome: 'timeout', budgetMs });
        }
      }
    }
  } catch (error) {
    console.warn('[proxy/gemini] failed to write proxy log', error);
  }
}

async function recordGeminiChannelSuccessBestEffort(
  channelId: number,
  latencyMs: number,
  modelName: string,
): Promise<void> {
  try {
    await tokenRouter.recordSuccess?.(channelId, latencyMs, 0, modelName);
  } catch (error) {
    console.warn('[proxy/gemini] failed to record channel success', error);
  }
}

export async function geminiProxyRoute(app: FastifyInstance) {
  const listModels = async (request: FastifyRequest, reply: FastifyReply) => {
    const apiVersion = geminiGenerateContentTransformer.resolveProxyApiVersion(
      request.params as { geminiApiVersion?: string } | undefined,
    );
    const downstreamPath = resolveDownstreamPath(request);
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
    });
    const debugTrace = await startSurfaceProxyDebugTrace({
      downstreamPath,
      clientKind: clientContext.clientKind,
      sessionId: clientContext.sessionId || null,
      traceHint: clientContext.traceHint || null,
      requestedModel: null,
      requestHeaders: request.headers as Record<string, unknown>,
      requestBody: null,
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
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const requestStartedAtMs = Date.now();
    let maxRetries = getProxyMaxChannelRetries();
    let failoverBudgetMs = 0;

    const bodyReadGuards = { idleTimeoutMs: resolveProxyStreamIdleTimeoutMs(), signal: wireReplyGoneAbortSignal(reply) };
    let retryCount = 0;
    let lastStatus = 503;
    let lastText = 'No available channels for Gemini models';
    let lastContentType = 'application/json';

    // Model listing probes real channels, so its failures must obey the same disposition
    // gate as generateContent: a 400/401 on a probe should not burn the channel counter.
    const failureToolkit = createSurfaceFailureToolkit({
      warningScope: 'gemini',
      downstreamPath,
      maxRetries,
      clientContext,
      backoffMs: config.proxyFailoverBackoffMs,
    });

    while (retryCount <= maxRetries) {
      const selected = forcedChannelId !== null
        ? (retryCount === 0
          ? await selectPreferredGeminiProbeChannel(request, forcedChannelId, excludeChannelIds)
          : null)
        : (retryCount === 0
          ? await selectGeminiChannel(request)
          : await selectNextGeminiProbeChannel(request, excludeChannelIds));
      if (!selected) {
        await finalizeDebugFailure(lastStatus, lastText, null);
        return reply.code(lastStatus).type(lastContentType).send(lastText);
      }

      excludeChannelIds.push(selected.channel.id);
      await safeUpdateSurfaceProxyDebugSelection(debugTrace, {
        stickySessionKey: null,
        stickyHitChannelId: null,
        selectedChannelId: selected.channel.id,
        selectedRouteId: selected.channel.routeId ?? null,
        selectedAccountId: selected.account.id,
        selectedSiteId: selected.site.id,
        selectedSitePlatform: selected.site.platform,
      });

      try {
        if (!isDirectGeminiFamilyPlatform(selected.site.platform)) {
          let models = await readRouteAwareGeminiModels(request);
          if (models.length <= 0) {
            await routeRefreshWorkflow.refreshModelsAndRebuildRoutesBounded();
            models = await readRouteAwareGeminiModels(request);
          }
          await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
            decisionSummary: {
              retryCount,
              pathKind: 'route-aware-gemini-models',
            },
          });
          await finalizeDebugSuccess(200, null, { 'content-type': 'application/json' }, { models });
          return reply.code(200).send({ models });
        }

        if (isGeminiCliPlatform(selected.site.platform)) {
          const filtered = await filterGeminiListedModelsForPolicy(
            { models: GEMINI_CLI_STATIC_MODELS },
            request,
          );
          await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
            decisionSummary: {
              retryCount,
              pathKind: 'gemini-cli-static-models',
            },
          });
          await finalizeDebugSuccess(200, null, { 'content-type': 'application/json' }, filtered);
          return reply.code(200).send(filtered);
        }

        const targetUrl = geminiGenerateContentTransformer.resolveModelsUrl(selected.site.url, apiVersion, selected.tokenValue);
        const upstreamPath = `/${apiVersion}/models`;
        const upstream = await fetch(
          targetUrl,
          { method: 'GET' },
        );
        const text = await readRuntimeResponseText(upstream, bodyReadGuards);
        await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
          attemptIndex: retryCount,
          endpoint: 'gemini-models',
          requestPath: upstreamPath,
          targetUrl,
          runtimeExecutor: 'default',
          requestHeaders: null,
          requestBody: null,
          responseStatus: upstream.status,
          responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
          responseBody: parseSurfaceProxyDebugTextPayload(text),
          rawErrorText: upstream.ok ? null : text,
          recoverApplied: false,
          downgradeDecision: false,
          downgradeReason: null,
          memoryWrite: null,
        });
        if (!upstream.ok) {
          lastStatus = upstream.status;
          lastText = text;
          lastContentType = upstream.headers.get('content-type') || 'application/json';
          await failureToolkit.recordChannelFailure({
            selected,
            // Listing probes no specific model, so no model-scoped disposition rule applies.
            modelName: '',
            status: upstream.status,
            errorText: text,
          });
          if (shouldRetryChannelForFailure({ status: upstream.status, errorText: text })
            && canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })) {
            retryCount += 1;
            continue;
          }
          await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), upstreamPath);
          return reply.code(lastStatus).type(lastContentType).send(lastText);
        }

        try {
          const parsed = JSON.parse(text);
          const filtered = await filterGeminiListedModelsForPolicy(parsed, request);
          await finalizeDebugSuccess(upstream.status, upstreamPath, buildSurfaceProxyDebugResponseHeaders(upstream), filtered);
          return reply.code(upstream.status).send(filtered);
        } catch {
          await finalizeDebugSuccess(upstream.status, upstreamPath, buildSurfaceProxyDebugResponseHeaders(upstream), text);
          return reply.code(upstream.status).type(upstream.headers.get('content-type') || 'application/json').send(text);
        }
      } catch (error) {
        await failureToolkit.recordChannelFailure({
          selected,
          // Listing probes no specific model, so no model-scoped disposition rule applies.
          modelName: '',
          status: 502,
          errorText: error instanceof Error ? error.message : 'Gemini upstream request failed',
        });
        lastStatus = 502;
        lastContentType = 'application/json';
        lastText = JSON.stringify({
          error: {
            message: error instanceof Error ? error.message : 'Gemini upstream request failed',
            type: 'upstream_error',
          },
        });
        if (canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })) {
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), null);
        return reply.code(lastStatus).type(lastContentType).send(lastText);
      }
    }
  };

  const handleGenerateContent = async (
    request: FastifyRequest,
    reply: FastifyReply,
    options?: {
      downstreamProtocol?: 'gemini' | 'gemini-cli';
      action?: 'generateContent' | 'streamGenerateContent' | 'countTokens';
    },
  ) => {
    const downstreamProtocol = options?.downstreamProtocol || 'gemini';
    const isGeminiCliDownstream = downstreamProtocol === 'gemini-cli';
    const cliRequestedModel = isGeminiCliDownstream
      ? (typeof (request.body as Record<string, unknown> | null | undefined)?.model === 'string'
        ? String((request.body as Record<string, unknown>).model).trim()
        : '')
      : '';
    const parsedPath = isGeminiCliDownstream
      ? {
        apiVersion: 'v1beta',
        modelActionPath: `models/${cliRequestedModel}:${options?.action || 'generateContent'}`,
        isStreamAction: options?.action === 'streamGenerateContent',
        requestedModel: cliRequestedModel,
      }
      : geminiGenerateContentTransformer.parseProxyRequestPath({
        rawUrl: request.raw.url || request.url || '',
        params: request.params as { geminiApiVersion?: string } | undefined,
      });
    const { apiVersion, modelActionPath, isStreamAction, requestedModel } = parsedPath;
    const isCountTokensAction = isGeminiCliDownstream
      ? options?.action === 'countTokens'
      : modelActionPath.endsWith(':countTokens');
    const rawUrl = request.raw.url || request.url || '';
    const wantsSseEnvelope = (
      isStreamAction
      && (isGeminiCliDownstream || /(?:^|[?&])alt=sse(?:&|$)/i.test(rawUrl))
    );
    if (!requestedModel) {
      return reply.code(400).send({
        error: { message: 'Gemini model path is required', type: 'invalid_request_error' },
      });
    }

    const policy = getDownstreamRoutingPolicy(request);
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamPath = resolveDownstreamPath(request);
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body: request.body,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    // Same session affinity key as the chat/responses doors: only clients with
    // a stable session identity (and a bound channel) take the sticky path.
    const stickySessionKey = buildSurfaceStickySessionKey({
      clientContext,
      requestedModel,
      downstreamPath,
      downstreamApiKeyId,
    });
    const requestTraceId = resolveRequestTraceId(request.headers);
    setRequestTraceIdHeader(reply, requestTraceId);
    const debugTrace = await startSurfaceProxyDebugTrace({
      downstreamPath,
      clientKind: clientContext.clientKind,
      sessionId: clientContext.sessionId || null,
      traceHint: clientContext.traceHint || null,
      requestedModel,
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
    let maxRetries = getProxyMaxChannelRetries();
    let failoverBudgetMs = 0;
    try {
      const eligibleCount = await tokenRouter.countEligibleChannels(requestedModel, policy);
      const limits = resolveProxyFailoverLimits(eligibleCount);
      maxRetries = limits.maxRetries;
      failoverBudgetMs = limits.budgetMs;
    } catch {
      // keep static maxRetries fallback
    }

    const bodyReadGuards = { idleTimeoutMs: resolveProxyStreamIdleTimeoutMs(), signal: wireReplyGoneAbortSignal(reply) };
    let retryCount = 0;
    let lastStatus = 503;
    let lastText = 'No available channels for this model';
    let lastContentType = 'application/json';

    // One failure policy for every surface, built after the budget resolution above settles
    // `maxRetries`. It currently backs the recording calls only; the retry decision still
    // lives in the loop and moves here in the next step.
    const failureToolkit = createSurfaceFailureToolkit({
      warningScope: 'gemini',
      downstreamPath,
      maxRetries,
      clientContext,
      downstreamApiKeyId,
      traceId: requestTraceId,
      backoffMs: config.proxyFailoverBackoffMs,
    });

    while (retryCount <= maxRetries) {
      // One selection path for every surface: sticky/last-success affinity,
      // probe-rate rebalancing, concurrency spread, forced tester channel and
      // the first-attempt route refresh all live in the shared selector.
      const selected = await selectSurfaceChannelForAttempt({
        requestedModel,
        downstreamPolicy: policy,
        excludeChannelIds,
        retryCount,
        stickySessionKey,
        forcedChannelId,
        downstreamApiKeyId,
      });
      const stickyHitChannelId = selected && stickySessionKey && getSurfaceStickyPreferredChannelId(stickySessionKey) === selected.channel.id
        ? selected.channel.id
        : null;
      if (!selected) {
        // A model with no route is a client error (404 model_not_found); a routed
        // model whose channels are unavailable keeps the historical 503.
        const noChannel = await resolveNoChannelFailure({
          requestedModel,
          downstreamPolicy: policy,
          retryCount,
          forcedChannelId,
        });
        lastStatus = noChannel.status;
        lastContentType = 'application/json';
        lastText = JSON.stringify(noChannel.payload);
        await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), null);
        return reply.code(lastStatus).type(lastContentType).send(lastText);
      }

      excludeChannelIds.push(selected.channel.id);
      await safeUpdateSurfaceProxyDebugSelection(debugTrace, {
        stickySessionKey,
        stickyHitChannelId,
        selectedChannelId: selected.channel.id,
        selectedRouteId: selected.channel.routeId ?? null,
        selectedAccountId: selected.account.id,
        selectedSiteId: selected.site.id,
        selectedSitePlatform: selected.site.platform,
      });

      const actualModel = selected.actualModel || requestedModel;
      const normalizedBody = geminiGenerateContentTransformer.inbound.normalizeRequest(
        isGeminiCliDownstream ? omitGeminiCliModelField(request.body) : (request.body || {}),
        actualModel,
      );
      const isGeminiCli = isGeminiCliPlatform(selected.site.platform);
      const isInternalGemini = isInternalGeminiPlatform(selected.site.platform);
      const isDirectGeminiFamily = isDirectGeminiFamilyPlatform(selected.site.platform);
      const startTime = Date.now();
      // Same window decision as the chat/responses doors: the budget belongs to
      // the upstream bucket, not to the protocol this client spoke.
      const firstByteTimeoutMs = resolveSurfaceFirstByteWindowMs({
        routeId: selected.channel.routeId,
        siteId: selected.site.id,
        modelName: requestedModel,
        isStream: isStreamAction,
        retryCount,
      });
      let upstreamPath = '';
      // Guarded per-session lease, same as the chat/responses doors: a
      // saturated channel queues here instead of being hammered in parallel.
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
        await failureToolkit.recordChannelFailure({
          selected,
          modelName: requestedModel,
          status: 503,
          errorText: busyMessage,
        });

        await logProxy(
          selected,
          requestedModel,
          'failed',
          503,
          leaseResult.waitMs,
          busyMessage,
          retryCount,
          downstreamPath,
          null,
          clientContext,
          0,
          0,
          0,
          isStreamAction,
          null,
          requestTraceId,
        );
        if (
          canFailoverToNextChannel(reply)
          && canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })
        ) {
          retryCount += 1;
          continue;
        }
        const busyPayload = {
          error: {
            message: busyMessage,
            type: 'server_error' as const,
          },
        };
        await finalizeDebugFailure(503, busyPayload, null);
        sendReplyIfWritable(reply, 503, busyPayload);
        return reply;
      }
      const channelLease = leaseResult.lease;
      const redaction = createRedactionSession(selected.site, {
        downstreamPath: request.url,
        modelRequested: requestedModel,
        modelActual: actualModel,
        siteId: selected.site.id,
        siteName: selected.site.name,
      });

      try {
        if (isDirectGeminiFamily) {
          await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
            decisionSummary: {
              retryCount,
              pathKind: 'direct-gemini-family',
              isGeminiCli,
              isInternalGemini,
              isCountTokensAction,
              isStreamAction,
            },
          });
          const actualModelAction = modelActionPath.replace(
            /^models\/[^:]+/,
            `models/${actualModel}`,
          );
          const internalGeminiAction = isCountTokensAction
            ? 'countTokens'
            : (
              isGeminiCli
                ? (isStreamAction ? 'streamGenerateContent' : 'generateContent')
                : resolveAntigravityProviderAction(
                  isStreamAction ? 'streamGenerateContent' : 'generateContent',
                  isStreamAction,
                  actualModel,
                )
            );
          upstreamPath = isInternalGemini
            ? buildGeminiCliActionPath({ action: internalGeminiAction })
            : resolveUpstreamPath(apiVersion, actualModelAction);
          const query = new URLSearchParams(request.query as Record<string, string>).toString();
          const channelProxyUrl = resolveChannelProxyUrl(selected.site, selected.account.extraConfig);
          const buildDirectDispatchState = () => {
            const requestBody = isInternalGemini
              ? (
                isCountTokensAction
                  ? { request: normalizedBody }
                  : wrapGeminiCliRequest({
                    modelName: actualModel,
                    projectId: '',
                    request: normalizedBody as Record<string, unknown>,
                  })
              )
              : normalizedBody;
            const requestHeaders = isInternalGemini
              ? {
                'Content-Type': 'application/json',
                ...(internalGeminiAction === 'streamGenerateContent' ? { Accept: 'text/event-stream' } : {}),
                Authorization: `Bearer ${selected.tokenValue}`,
              }
              : {
                'Content-Type': 'application/json',
              };
            const maskedRequestBody = redaction
              ? redaction.maskBody(requestBody)
              : requestBody;
            const targetUrl = isInternalGemini
              ? `${selected.site.url}${upstreamPath}`
              : geminiGenerateContentTransformer.resolveActionUrl(
                selected.site.url,
                apiVersion,
                actualModelAction,
                selected.tokenValue,
                query,
              );
            const runtimeExecutor = isInternalGemini
              ? (isGeminiCli ? 'gemini-cli' : 'antigravity')
              : 'default';

            return {
              requestBody: maskedRequestBody as Record<string, unknown>,
              requestHeaders,
              targetUrl,
              runtimeExecutor,
              dispatch: (signal?: AbortSignal) => (
                isInternalGemini
                  ? dispatchRuntimeRequest({
                    siteUrl: selected.site.url,
                    targetUrl,
                    signal,
                    request: {
                      endpoint: 'chat',
                      path: upstreamPath,
                      headers: requestHeaders,
                      body: maskedRequestBody as Record<string, unknown>,
                      runtime: {
                        executor: isGeminiCli ? 'gemini-cli' : 'antigravity',
                        modelName: actualModel,
                        stream: isStreamAction,
                        action: internalGeminiAction,
                      },
                    },
                    buildInit: async (_requestUrl, requestForFetch) => withSiteRecordProxyRequestInit(selected.site, {
                      method: 'POST',
                      headers: requestForFetch.headers,
                      body: JSON.stringify(requestForFetch.body),
                    }, channelProxyUrl),
                  })
                  : fetch(targetUrl, {
                    method: 'POST',
                    headers: requestHeaders,
                    body: JSON.stringify(maskedRequestBody),
                    signal,
                  })
              ),
            };
          };

          let directDispatchState = buildDirectDispatchState();
          const dispatchWithObservedFirstByte = async () => fetchWithObservedFirstByte(
            (signal) => directDispatchState.dispatch(signal),
            {
              firstByteTimeoutMs,
              startedAtMs: Date.now(),
            },
          );
          let upstream = await dispatchWithObservedFirstByte();
          let firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;
          let contentType = upstream.headers.get('content-type') || 'application/json';
          const recoverApplied = false;
          if (!upstream.ok) {
            lastStatus = upstream.status;
            lastContentType = contentType;
            lastText = await readRuntimeResponseText(upstream, bodyReadGuards);
            await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
              attemptIndex: retryCount,
              endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
              requestPath: upstreamPath,
              targetUrl: directDispatchState.targetUrl,
              runtimeExecutor: directDispatchState.runtimeExecutor,
              requestHeaders: directDispatchState.requestHeaders,
              requestBody: directDispatchState.requestBody,
              responseStatus: upstream.status,
              responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
              responseBody: parseSurfaceProxyDebugTextPayload(lastText),
              rawErrorText: lastText,
              recoverApplied,
              downgradeDecision: false,
              downgradeReason: null,
              memoryWrite: null,
            });
            await failureToolkit.recordChannelFailure({
              selected,
              modelName: requestedModel,
              status: upstream.status,
              errorText: lastText,
            });
            clearSurfaceChannelAffinity({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
            });

            await logProxy(
              selected,
              requestedModel,
              'failed',
              lastStatus,
              Date.now() - startTime,
              lastText,
              retryCount,
              downstreamPath,
              upstreamPath,
              clientContext,
              0,
              0,
              0,
              isStreamAction,
              firstByteLatencyMs,
          requestTraceId,);
            if (shouldRetryChannelForFailure({ status: lastStatus, errorText: lastText, modelName: requestedModel })
              && canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })) {
              retryCount += 1;
              continue;
            }

            try {
              await finalizeDebugFailure(lastStatus, JSON.parse(lastText), upstreamPath);
              return reply.code(lastStatus).send(JSON.parse(lastText));
            } catch {
              await finalizeDebugFailure(lastStatus, lastText, upstreamPath);
              return reply.code(lastStatus).type(lastContentType).send(lastText);
            }
          }

          if (geminiGenerateContentTransformer.stream.isSseContentType(contentType)) {
            const upstreamReader = getRuntimeResponseReader(upstream);
            let reader = isInternalGemini && !isGeminiCliDownstream && upstreamReader
              ? createGeminiCliStreamReader(upstreamReader)
              : upstreamReader;
            reader = reader ? createIdleGuardedStreamReader({
              reader,
              timeoutMs: resolveProxyStreamIdleTimeoutMs(),
            }) : reader;
            const captureStreamChunks = debugTrace?.options.captureStreamChunks === true;
            if (!reader) {
              const latency = Date.now() - startTime;
              const responseBody = captureStreamChunks
                ? ''
                : { stream: true, usage: EMPTY_PROXY_USAGE };
              await recordGeminiChannelSuccessBestEffort(selected.channel.id, latency, actualModel);
              bindSurfaceStickyChannel({
                stickySessionKey,
                selected,
                requestedModel,
                downstreamApiKeyId,
              });

              await logProxy(
                selected,
                requestedModel,
                'success',
                upstream.status,
                latency,
                null,
                retryCount,
                downstreamPath,
                upstreamPath,
                clientContext,
                0,
                0,
                0,
                isStreamAction,
                firstByteLatencyMs,
          requestTraceId,);
              await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
                attemptIndex: retryCount,
                endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
                requestPath: upstreamPath,
                targetUrl: directDispatchState.targetUrl,
                runtimeExecutor: directDispatchState.runtimeExecutor,
                requestHeaders: directDispatchState.requestHeaders,
                requestBody: directDispatchState.requestBody,
                responseStatus: upstream.status,
                responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
                responseBody,
                rawErrorText: null,
                recoverApplied,
                downgradeDecision: false,
                downgradeReason: null,
                memoryWrite: null,
              });
              await finalizeDebugSuccess(
                upstream.status,
                upstreamPath,
                buildSurfaceProxyDebugResponseHeaders(upstream),
                responseBody,
              );
              return reply.code(upstream.status).type(contentType || 'text/event-stream').send('');
            }
            if (isFastifyReplyCommitted(reply)) {
              // Downstream already committed by a prior attempt — cannot re-open headers.
              throw new Error('Cannot start Gemini stream after response already committed');
            }
            reply.hijack();
            reply.raw.statusCode = upstream.status;
            reply.raw.setHeader('Content-Type', contentType || 'text/event-stream');
            const aggregateState = geminiGenerateContentTransformer.stream.createAggregateState();
            const decoder = new TextDecoder();
            let rest = '';
            let rawStreamText = '';
            // Propagate a downstream client disconnect to the upstream reader so
            // long Gemini streams stop burning upstream quota when nobody is
            // listening (parity with chat/responses surfaces).
            const unwireStreamCancel = wireStreamCancelOnClientDisconnect(
              reply,
              () => (reader ? () => reader.cancel('client disconnected') : null),
            );
            try {
              while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                if (!value) continue;
                const chunkText = decoder.decode(value, { stream: true });
                if (captureStreamChunks) {
                  rawStreamText += chunkText;
                }
                const consumed = geminiGenerateContentTransformer.stream.consumeUpstreamSseBuffer(
                  aggregateState,
                  rest + chunkText,
                );
                rest = consumed.rest;
                for (const line of consumed.lines) {
                  const restorer = redaction?.stream();
                  reply.raw.write(restorer ? restorer.push(line) : line);
                }
              }
              const tail = decoder.decode();
              if (tail) {
                if (captureStreamChunks) {
                  rawStreamText += tail;
                }
                const consumed = geminiGenerateContentTransformer.stream.consumeUpstreamSseBuffer(
                  aggregateState,
                  rest + tail,
                );
                for (const line of consumed.lines) {
                  const restorer = redaction?.stream();
                  reply.raw.write(restorer ? restorer.push(line) : line);
                }
              }
              const streamRest = redaction?.stream().finish();
              if (streamRest) reply.raw.write(streamRest);
              const parsedUsage = parseProxyUsage(aggregateState);
              const latency = Date.now() - startTime;
              const responseBody = captureStreamChunks
                ? rawStreamText
                : { stream: true, usage: parsedUsage };
              await recordGeminiChannelSuccessBestEffort(selected.channel.id, latency, actualModel);
              bindSurfaceStickyChannel({
                stickySessionKey,
                selected,
                requestedModel,
                downstreamApiKeyId,
              });

              await logProxy(
                selected,
                requestedModel,
                'success',
                upstream.status,
                latency,
                null,
                retryCount,
                downstreamPath,
                upstreamPath,
                clientContext,
                parsedUsage.promptTokens,
                parsedUsage.completionTokens,
                parsedUsage.totalTokens,
                isStreamAction,
                firstByteLatencyMs,
          requestTraceId,);
              await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
                attemptIndex: retryCount,
                endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
                requestPath: upstreamPath,
                targetUrl: directDispatchState.targetUrl,
                runtimeExecutor: directDispatchState.runtimeExecutor,
                requestHeaders: directDispatchState.requestHeaders,
                requestBody: directDispatchState.requestBody,
                responseStatus: upstream.status,
                responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
                responseBody,
                rawErrorText: null,
                recoverApplied,
                downgradeDecision: false,
                downgradeReason: null,
                memoryWrite: null,
              });
              await finalizeDebugSuccess(
                upstream.status,
                upstreamPath,
                buildSurfaceProxyDebugResponseHeaders(upstream),
                responseBody,
              );
              return;
            } catch (error) {
              const latency = Date.now() - startTime;
              const errorMessage = error instanceof Error
                ? error.message
                : 'Gemini upstream stream failed';
              const parsedUsage = parseProxyUsage(aggregateState);
              const responseBody = captureStreamChunks
                ? rawStreamText
                : { stream: true, usage: parsedUsage, error: errorMessage };
              await failureToolkit.recordChannelFailure({
                selected,
                modelName: requestedModel,
                status: 502,
                errorText: errorMessage,
              });
              clearSurfaceChannelAffinity({
                stickySessionKey,
                selected,
                requestedModel,
                downstreamApiKeyId,
              });

              await logProxy(
                selected,
                requestedModel,
                'failed',
                502,
                latency,
                errorMessage,
                retryCount,
                downstreamPath,
                upstreamPath,
                clientContext,
                parsedUsage.promptTokens,
                parsedUsage.completionTokens,
                parsedUsage.totalTokens,
                isStreamAction,
                firstByteLatencyMs,
          requestTraceId,);
              await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
                attemptIndex: retryCount,
                endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
                requestPath: upstreamPath,
                targetUrl: directDispatchState.targetUrl,
                runtimeExecutor: directDispatchState.runtimeExecutor,
                requestHeaders: directDispatchState.requestHeaders,
                requestBody: directDispatchState.requestBody,
                responseStatus: upstream.status,
                responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
                responseBody,
                rawErrorText: errorMessage,
                recoverApplied,
                downgradeDecision: false,
                downgradeReason: null,
                memoryWrite: null,
              });
              await safeFinalizeSurfaceProxyDebugTrace(debugTrace, {
                finalStatus: 'failed',
                finalHttpStatus: upstream.status,
                finalUpstreamPath: upstreamPath,
                finalResponseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
                finalResponseBody: responseBody,
              });
              return;
            } finally {
              unwireStreamCancel();
              reader.releaseLock();
              reply.raw.end();
            }
          }

          const text = await readRuntimeResponseText(upstream, bodyReadGuards);
          const aggregateState = geminiGenerateContentTransformer.stream.createAggregateState();
          let parsedUsage = EMPTY_PROXY_USAGE;
          try {
            const parsed = JSON.parse(text);
            const unwrappedPayload = isInternalGemini && !isGeminiCliDownstream
              ? unwrapGeminiCliPayload(parsed)
              : parsed;
            const responsePayload = isCountTokensAction
              ? unwrappedPayload
              : geminiGenerateContentTransformer.stream.serializeUpstreamJsonPayload(
                aggregateState,
                unwrappedPayload,
                isStreamAction,
              );
            parsedUsage = parseProxyUsage(aggregateState);
            const latency = Date.now() - startTime;
            await recordGeminiChannelSuccessBestEffort(selected.channel.id, latency, actualModel);
            bindSurfaceStickyChannel({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
            });

            await logProxy(
              selected,
              requestedModel,
              'success',
              upstream.status,
              latency,
              null,
              retryCount,
              downstreamPath,
              upstreamPath,
              clientContext,
              parsedUsage.promptTokens,
              parsedUsage.completionTokens,
              parsedUsage.totalTokens,
              isStreamAction,
              firstByteLatencyMs,
          requestTraceId,);
            await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
              attemptIndex: retryCount,
              endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
              requestPath: upstreamPath,
              targetUrl: directDispatchState.targetUrl,
              runtimeExecutor: directDispatchState.runtimeExecutor,
              requestHeaders: directDispatchState.requestHeaders,
              requestBody: directDispatchState.requestBody,
              responseStatus: upstream.status,
              responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
              responseBody: responsePayload,
              rawErrorText: null,
              recoverApplied,
              downgradeDecision: false,
              downgradeReason: null,
              memoryWrite: null,
            });
            await finalizeDebugSuccess(
              upstream.status,
              upstreamPath,
              buildSurfaceProxyDebugResponseHeaders(upstream),
              isGeminiCliDownstream && !isCountTokensAction
                ? { response: responsePayload }
                : responsePayload,
            );
            return reply.code(upstream.status).send(
              isGeminiCliDownstream && !isCountTokensAction
                ? { response: responsePayload }
                : responsePayload,
            );
          } catch {
            const latency = Date.now() - startTime;
            await recordGeminiChannelSuccessBestEffort(selected.channel.id, latency, actualModel);
            bindSurfaceStickyChannel({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
            });

            await logProxy(
              selected,
              requestedModel,
              'success',
              upstream.status,
              latency,
              null,
              retryCount,
              downstreamPath,
              upstreamPath,
              clientContext,
              0,
              0,
              0,
              isStreamAction,
              firstByteLatencyMs,
          requestTraceId,);
            await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
              attemptIndex: retryCount,
              endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
              requestPath: upstreamPath,
              targetUrl: directDispatchState.targetUrl,
              runtimeExecutor: directDispatchState.runtimeExecutor,
              requestHeaders: directDispatchState.requestHeaders,
              requestBody: directDispatchState.requestBody,
              responseStatus: upstream.status,
              responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
              responseBody: text,
              rawErrorText: null,
              recoverApplied,
              downgradeDecision: false,
              downgradeReason: null,
              memoryWrite: null,
            });
            await finalizeDebugSuccess(
              upstream.status,
              upstreamPath,
              buildSurfaceProxyDebugResponseHeaders(upstream),
              text,
            );
            return reply.code(upstream.status).type(contentType || 'application/json').send(redaction ? redaction.restoreBody(text) : text);
          }
        }

        if (isCountTokensAction) {
          lastStatus = 501;
          lastContentType = 'application/json';
          lastText = JSON.stringify({
            error: {
              message: 'Gemini countTokens compatibility is not implemented for this upstream',
              type: 'invalid_request_error',
            },
          });
          await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
            decisionSummary: {
              retryCount,
              pathKind: 'gemini-compat-count-tokens-unsupported',
            },
          });
          await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), null);
          return reply.code(lastStatus).type(lastContentType).send(lastText);
        }

        const openAiBody = geminiGenerateContentTransformer.compatibility.buildOpenAiBodyFromGeminiRequest({
          body: normalizedBody as Record<string, unknown>,
          modelName: actualModel,
          stream: isStreamAction,
        });
        const conversationFileSummary = summarizeConversationFileInputsInOpenAiBody(openAiBody);
        const hasNonImageFileInput = conversationFileSummary.hasDocument;
        const endpointCandidates = await resolveUpstreamEndpointCandidates(
          {
            site: selected.site,
            account: selected.account,
          },
          actualModel,
          'openai',
          requestedModel,
          {
            hasNonImageFileInput,
            conversationFileSummary,
          },
        );
        const endpointRuntimeContext = {
          siteId: selected.site.id,
          modelName: actualModel,
          downstreamFormat: 'openai' as const,
          requestedModelHint: requestedModel,
          requestCapabilities: {
            hasNonImageFileInput,
            conversationFileSummary,
          },
        };
        await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
          endpointCandidates,
          endpointRuntimeState: getUpstreamEndpointRuntimeStateSnapshot(endpointRuntimeContext),
          decisionSummary: {
            retryCount,
            pathKind: 'gemini-compat-openai',
            isStreamAction,
            downstreamProtocol,
          },
        });
        const buildEndpointRequest = (
          endpoint: 'chat' | 'messages' | 'responses',
          requestOptions: { forceNormalizeClaudeBody?: boolean } = {},
        ) => {
          const endpointRequest = buildUpstreamEndpointRequest({
            endpoint,
            modelName: actualModel,
            stream: isStreamAction,
            tokenValue: selected.tokenValue,
            sitePlatform: selected.site.platform,
            siteUrl: selected.site.url,
            openaiBody: openAiBody,
            downstreamFormat: 'openai',
            forceNormalizeClaudeBody: requestOptions.forceNormalizeClaudeBody,
            downstreamHeaders: request.headers as Record<string, unknown>,
          });
          return {
            endpoint,
            path: endpointRequest.path,
            headers: endpointRequest.headers,
            body: endpointRequest.body as Record<string, unknown>,
            runtime: endpointRequest.runtime,
          };
        };
        const channelProxyUrl = resolveChannelProxyUrl(selected.site, selected.account.extraConfig);
        const dispatchRequest = (
          compatibilityRequest: BuiltEndpointRequest,
          targetUrl?: string,
          signal?: AbortSignal,
        ) => (
          dispatchRuntimeRequest({
            siteUrl: selected.site.url,
            targetUrl,
            signal,
            request: compatibilityRequest,
            buildInit: async (_requestUrl, requestForFetch) => withSiteRecordProxyRequestInit(selected.site, {
              method: 'POST',
              headers: requestForFetch.headers,
              body: JSON.stringify(requestForFetch.body),
            }, channelProxyUrl),
          })
        );
        const endpointStrategy = createChatEndpointStrategy({
          downstreamFormat: 'openai',
          endpointCandidates,
          modelName: actualModel,
          requestedModelHint: requestedModel,
          sitePlatform: selected.site.platform,
          isStream: isStreamAction,
          buildRequest: ({ endpoint, forceNormalizeClaudeBody }) => buildEndpointRequest(
            endpoint,
            { forceNormalizeClaudeBody },
          ),
        });
        const debugAttemptBase = reserveSurfaceProxyDebugAttemptBase(debugTrace, endpointCandidates.length);
        const endpointResult = await executeEndpointFlow({
        bodyReadOptions: bodyReadGuards,
          siteUrl: selected.site.url,
          requestOverrideRules: selected.channel.requestOverrideRules ?? null,
          paramOverride: selected.site.paramOverride ?? null,
          disableCrossProtocolFallback: config.disableCrossProtocolFallback,
          firstByteTimeoutMs,
          endpointCandidates,
          buildRequest: (endpoint) => buildEndpointRequest(endpoint),
          dispatchRequest,
          maskRequestBody: redaction
            ? (body) => redaction.maskBody(body) as Record<string, unknown>
            : undefined,
          tryRecover: endpointStrategy.tryRecover,
          shouldAbortRemainingEndpoints: (ctx) => shouldAbortSameSiteEndpointFallback(
            ctx.response.status,
            ctx.rawErrText || ctx.errText,
          ),
          onAttemptFailure: async (ctx) => {
            const memoryWrite = recordUpstreamEndpointFailure({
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
            await safeUpdateSurfaceProxyDebugAttempt(debugTrace, debugAttemptBase + ctx.endpointIndex, {
              downgradeDecision: true,
              downgradeReason: ctx.errText,
              rawErrorText: ctx.rawErrText,
            });
          },
        });
        if (!endpointResult.ok) {
          lastStatus = endpointResult.status;
          lastContentType = 'application/json';
          lastText = JSON.stringify({
            error: {
              message: endpointResult.errText,
              type: 'upstream_error',
            },
          });
          await failureToolkit.recordChannelFailure({
            selected,
            modelName: requestedModel,
            status: endpointResult.status,
            errorText: endpointResult.rawErrText || endpointResult.errText,
          });
          clearSurfaceChannelAffinity({
            stickySessionKey,
            selected,
            requestedModel,
            downstreamApiKeyId,
          });

          await logProxy(
            selected,
            requestedModel,
            'failed',
            lastStatus,
            Date.now() - startTime,
            endpointResult.errText,
            retryCount,
            downstreamPath,
            null,
            clientContext,
            0,
            0,
            0,
            isStreamAction,
            null,
          requestTraceId,);
          if (shouldRetryChannelForFailure({
            status: endpointResult.status,
            errorText: endpointResult.rawErrText || endpointResult.errText,
            modelName: requestedModel,
          }) && canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })) {
            retryCount += 1;
            continue;
          }
          await finalizeDebugFailure(lastStatus, JSON.parse(lastText), null).catch(async () => {
            await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), null);
          });
          return reply.code(lastStatus).type(lastContentType).send(lastText);
        }

        upstreamPath = endpointResult.upstreamPath;
        const upstream = endpointResult.upstream;
        const firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;

        // The compatibility path talks to OpenAI-shaped upstreams, so a streaming request comes
        // back as chat SSE. Reading it as text and handing it to the *final* serializer emitted
        // the raw `data: {...}` frames as one chunk's text and logged 0/0 tokens; relay the SSE
        // frame by frame instead (native Gemini upstreams take the branch above).
        if (isStreamAction && geminiGenerateContentTransformer.stream.isSseContentType(upstream.headers.get('content-type'))) {
          const upstreamReader = getRuntimeResponseReader(upstream);
          if (!upstreamReader) {
            throw new Error('Gemini compatibility upstream stream is unreadable');
          }
          if (isFastifyReplyCommitted(reply)) {
            throw new Error('Cannot start Gemini stream after response already committed');
          }
          const captureStreamChunks = debugTrace?.options.captureStreamChunks === true;
          reply.hijack();
          reply.raw.statusCode = upstream.status;
          reply.raw.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
          reply.raw.setHeader('Cache-Control', 'no-cache');
          const reader = createIdleGuardedStreamReader({
            reader: upstreamReader,
            timeoutMs: resolveProxyStreamIdleTimeoutMs(),
          });
          const unwireStreamCancel = wireStreamCancelOnClientDisconnect(
            reply,
            () => () => reader.cancel('client disconnected'),
          );
          try {
            const relayed = await relayOpenAiChatSseToGeminiSse({
              reader,
              modelName: actualModel,
              responseId: `chatcmpl-meta-${Date.now()}`,
              write: (line) => {
                const restorer = redaction?.stream();
                reply.raw.write(restorer ? restorer.push(line) : line);
              },
              wrapResponsePayload: isGeminiCliDownstream,
            });
            const latency = Date.now() - startTime;
            const responseBody = captureStreamChunks
              ? relayed.rawStreamText
              : { stream: true, usage: relayed.usage };
            await recordGeminiChannelSuccessBestEffort(selected.channel.id, latency, actualModel);
            bindSurfaceStickyChannel({
              stickySessionKey,
              selected,
              requestedModel,
              downstreamApiKeyId,
            });
            await logProxy(
              selected,
              requestedModel,
              'success',
              upstream.status,
              latency,
              null,
              retryCount,
              downstreamPath,
              upstreamPath,
              clientContext,
              relayed.usage.promptTokens,
              relayed.usage.completionTokens,
              relayed.usage.totalTokens,
              isStreamAction,
              firstByteLatencyMs,
              requestTraceId,
            );
            await safeInsertSurfaceProxyDebugAttempt(debugTrace, {
              attemptIndex: retryCount,
              endpoint: 'gemini-compat-openai',
              requestPath: upstreamPath,
              targetUrl: upstreamPath,
              runtimeExecutor: 'default',
              requestHeaders: {},
              requestBody: null,
              responseStatus: upstream.status,
              responseHeaders: buildSurfaceProxyDebugResponseHeaders(upstream),
              responseBody,
              rawErrorText: null,
              recoverApplied: false,
              downgradeDecision: false,
              downgradeReason: null,
              memoryWrite: null,
            });
            await finalizeDebugSuccess(
              upstream.status,
              upstreamPath,
              buildSurfaceProxyDebugResponseHeaders(upstream),
              responseBody,
            );
            return reply;
          } catch (error) {
            const latency = Date.now() - startTime;
            const errorMessage = error instanceof Error ? error.message : 'Gemini upstream stream failed';
            await failureToolkit.recordChannelFailure({
              selected,
              modelName: requestedModel,
              status: 502,
              errorText: errorMessage,
            });
            await logProxy(
              selected,
              requestedModel,
              'failed',
              502,
              latency,
              errorMessage,
              retryCount,
              downstreamPath,
              upstreamPath,
              clientContext,
              0,
              0,
              0,
              isStreamAction,
              firstByteLatencyMs,
              requestTraceId,
            );
            await finalizeDebugFailure(502, { error: { message: errorMessage } }, upstreamPath).catch(() => undefined);
            return reply;
          } finally {
            const rest = redaction?.stream().finish();
            if (rest && !reply.raw.writableEnded) reply.raw.write(rest);
            unwireStreamCancel();
            if (!reply.raw.writableEnded) {
              reply.raw.end();
            }
          }
        }

        const rawText = await readRuntimeResponseText(upstream, bodyReadGuards);
        let upstreamData: unknown = rawText;
        try {
          upstreamData = JSON.parse(rawText);
        } catch {}
        const parsedUsage = parseProxyUsage(upstreamData);
        const normalizedFinal = normalizeUpstreamFinalResponse(upstreamData, actualModel, rawText);
        const geminiResponse = geminiGenerateContentTransformer.compatibility.serializeNormalizedFinalToGemini({
          normalized: normalizedFinal,
          usage: {
            promptTokens: parsedUsage.promptTokens,
            completionTokens: parsedUsage.completionTokens,
            totalTokens: parsedUsage.totalTokens,
          },
        });
        const latency = Date.now() - startTime;
        await recordGeminiChannelSuccessBestEffort(selected.channel.id, latency, actualModel);
        bindSurfaceStickyChannel({
          stickySessionKey,
          selected,
          requestedModel,
          downstreamApiKeyId,
        });

        await logProxy(
          selected,
          requestedModel,
          'success',
          upstream.status,
          latency,
          null,
          retryCount,
          downstreamPath,
          upstreamPath,
          clientContext,
          parsedUsage.promptTokens,
          parsedUsage.completionTokens,
          parsedUsage.totalTokens,
          isStreamAction,
          firstByteLatencyMs,
          requestTraceId,);
        const downstreamPayload = isGeminiCliDownstream
          ? { response: geminiResponse }
          : geminiResponse;
        await finalizeDebugSuccess(
          upstream.status,
          upstreamPath,
          buildSurfaceProxyDebugResponseHeaders(upstream),
          downstreamPayload,
        );
        if (wantsSseEnvelope) {
          // Some compatibility upstreams finish stream requests with a final JSON payload.
          // Preserve Gemini streaming UX by wrapping that terminal payload back into one SSE event.
          return reply
            .code(upstream.status)
            .type('text/event-stream; charset=utf-8')
            .send(geminiGenerateContentTransformer.stream.serializeSsePayload(redaction ? redaction.restoreBody(downstreamPayload) : downstreamPayload));
        }
        return reply.code(upstream.status).send(redaction ? redaction.restoreBody(downstreamPayload) : downstreamPayload);
      } catch (error: any) {
        if (error?.redactionBlocked === true) {
          const kind = typeof error?.kind === 'string' ? error.kind : '';
          const blockedPayload = {
            error: { message: 'privacy masking blocked this request', type: 'privacy_masking_blocked', kind },
          };
          await finalizeDebugFailure(503, blockedPayload, null);
          sendReplyIfWritable(reply, 503, blockedPayload);
          return reply;
        }
        lastStatus = 502;
        lastContentType = 'application/json';
        lastText = JSON.stringify({
          error: {
            message: error instanceof Error ? error.message : 'Gemini upstream request failed',
            type: 'upstream_error',
          },
        });
        await failureToolkit.recordChannelFailure({
          selected,
          modelName: requestedModel,
          status: 502,
          errorText: error instanceof Error ? error.message : 'Gemini upstream request failed',
        });
        clearSurfaceChannelAffinity({
          stickySessionKey,
          selected,
          requestedModel,
          downstreamApiKeyId,
        });

        await logProxy(
          selected,
          requestedModel,
          'failed',
          0,
          Date.now() - startTime,
          error instanceof Error ? error.message : 'Gemini upstream request failed',
          retryCount,
          downstreamPath,
          upstreamPath || null,
          clientContext,
          0,
          0,
          0,
          isStreamAction,
          null,
          requestTraceId,);
        if (
          canFailoverToNextChannel(reply)
          && canRetryChannelSelection(retryCount, forcedChannelId, Date.now() - requestStartedAtMs, { maxRetries, budgetMs: failoverBudgetMs })
        ) {
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), upstreamPath || null);
        sendReplyIfWritable(reply, lastStatus, lastText);
        return reply;
      } finally {
        channelLease.release();
      }
    }
  };

  const generateContent = async (request: FastifyRequest, reply: FastifyReply) => handleGenerateContent(request, reply);
  const geminiCliGenerateContent = async (request: FastifyRequest, reply: FastifyReply) => handleGenerateContent(request, reply, {
    downstreamProtocol: 'gemini-cli',
    action: 'generateContent',
  });
  const geminiCliStreamGenerateContent = async (request: FastifyRequest, reply: FastifyReply) => handleGenerateContent(request, reply, {
    downstreamProtocol: 'gemini-cli',
    action: 'streamGenerateContent',
  });
  const geminiCliCountTokens = async (request: FastifyRequest, reply: FastifyReply) => handleGenerateContent(request, reply, {
    downstreamProtocol: 'gemini-cli',
    action: 'countTokens',
  });

  app.get('/v1beta/models', listModels);
  app.get('/gemini/:geminiApiVersion/models', listModels);
  app.post('/v1beta/models/*', generateContent);
  app.post('/gemini/:geminiApiVersion/models/*', generateContent);
  app.post('/v1internal::generateContent', geminiCliGenerateContent);
  app.post('/v1internal::streamGenerateContent', geminiCliStreamGenerateContent);
  app.post('/v1internal::countTokens', geminiCliCountTokens);
}
