import { decideOriginalResponse, originalJsonFailure, responseDebugDecision, sendOriginalJson } from '../originalResponse.js';
import { forwardOriginalStream, settleOriginalStream } from './originalResponseStream.js';
import { prepareOriginalRequest, serializeProxyRequest, type ProxyPost } from '../originalRequest.js';
import { isDirectGeminiFamilyPlatform } from '../../services/channelProtocolSupport.js';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import { getCurrentRequestLifecycle, LogicalRequestError } from '../logicalRequestLifecycle.js';
import { withoutConnectionHeaders } from '../../shared/headers.js';
import { parseJsonSafe } from '../../shared/values.js';
import { fetch } from 'undici';
import { and, eq } from 'drizzle-orm';
import { getProxyAuthContext } from '../../middleware/auth.js';
import { config } from '../../config.js';
import { db, schema } from '../../db/index.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { isModelAllowedByPolicyOrAllowedRoutes } from '../../services/downstreamApiKeyService.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { getOauthInfoFromAccount } from '../../services/oauth/oauthAccount.js';
import { refreshOauthAccessTokenSingleflight } from '../../services/oauth/refreshSingleflight.js';
import { resolveChannelProxyUrl } from '../../services/siteProxy.js';
import * as routeRefreshWorkflow from '../../services/routeRefreshWorkflow.js';
import type { DownstreamRoutingPolicy } from '../../services/downstreamPolicyTypes.js';
import { getDownstreamRoutingPolicy, recordDownstreamCostUsage } from '../../services/downstreamPolicyService.js';
import { executeEndpointFlow, type BuiltEndpointRequest } from '../orchestration/endpointFlow.js';
import { buildUpstreamEndpointRequest } from '../../services/upstreamRequestBuilder.js';
import { resolveUpstreamEndpointCandidates } from '../../services/upstreamEndpointDerivation.js';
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
import { googleInternalPath } from '../providers/googleInternalPath.js';
import { resolveAntigravityProviderAction } from '../providers/antigravityRuntime.js';
import {
  unwrapGeminiCliRequest,
  wrapGeminiCliRequest,
} from '../../transformers/gemini/generate-content/cliBridge.js';
import { dispatchRuntimeRequest } from '../executors/runtimeExecutor.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import { summarizeConversationFileInputsInOpenAiBody } from '../capabilities/conversationFileCapabilities.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../executors/types.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta } from '../firstByteTimeout.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { shouldAbortSameSiteEndpointFallback } from '../../services/proxyRetryPolicy.js';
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
  buildSurfacePostInit,
  getSurfaceRequestFailure,
  handleSurfaceStreamReadError,
  recordMeteredSurfaceOutcome,
  runWithSurfaceSiteConcurrency,
  writeNoChannelProxyLog,
} from './sharedSurface.js';
import {
  buildSurfaceProviderHeaders,
  createSurfaceDebugFinalizers,
} from './surfaceRequestContext.js';
import {
  buildForcedChannelUnavailableMessage,
  canRetryChannelSelection,
  getTesterForcedChannelId,
} from '../channelSelection.js';
import { runProxyBestEffort } from '../proxyAccounting.js';

const geminiStream = geminiGenerateContentTransformer.stream;

const invalidResponse = {
  error: { code: 502, status: 'INTERNAL', message: 'Invalid Gemini upstream response' },
};

const GEMINI_MODEL_PROBES = [
  'gemini-2.5-flash',
  'gemini-2.0-flash',
  'gemini-1.5-flash',
  'gemini-pro',
];

function isAntigravityPlatform(platform: string): boolean {
  return platform.trim().toLowerCase() === 'antigravity';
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
  const rawUrl = request.raw.url || '';
  const withoutQuery = rawUrl.split('?')[0] || rawUrl;
  return withoutQuery || '/v1beta/models';
}

function resolveUpstreamPath(apiVersion: string, modelActionPath: string): string {
  const normalizedVersion = apiVersion.replace(/^\/+/, '');
  const normalizedAction = modelActionPath.replace(/^\/+/, '');
  return `/${normalizedVersion}/${normalizedAction}`;
}

function hasDownstreamModelRestrictions(policy: DownstreamRoutingPolicy): boolean {
  return policy.supportedModels.length > 0 || policy.allowedRouteIds.length > 0 || policy.denyAllWhenEmpty === true;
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
    const decision = await tokenRouter.explainSelection(modelName, [], policy);
    if (decision.selectedChannelId == null) continue;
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
    ...rows.map((row) => row.modelName.trim()).filter(Boolean),
    ...routeAliases.map((row) => (row.displayName ?? '').trim()).filter(Boolean),
  ])).sort();

  const allowed: Array<{ name: string; displayName: string }> = [];
  for (const modelName of deduped) {
    if (!await isModelAllowedByPolicyOrAllowedRoutes(modelName, policy)) continue;
    const decision = await tokenRouter.explainSelection(modelName, [], policy);
    if (decision.selectedChannelId == null) continue;
    allowed.push({
      name: `models/${modelName}`,
      displayName: modelName,
    });
  }

  return allowed;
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
    const { finalizeDebugFailure, finalizeDebugSuccess } = createSurfaceDebugFinalizers(debugTrace);
    const excludeChannelIds: number[] = [];
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    let retryCount = 0;
    let lastStatus = 503;
    let lastText = 'No available channels for Gemini models';
    let lastContentType = 'application/json';

    while (retryCount <= getProxyMaxChannelRetries()) {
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
        selectedRouteId: selected.channel.routeId,
        selectedAccountId: selected.account.id,
        selectedSiteId: selected.site.id,
        selectedSitePlatform: selected.site.platform,
      });

      try {
        if (!isDirectGeminiFamilyPlatform(selected.site.platform)) {
          let models = await readRouteAwareGeminiModels(request);
          if (models.length <= 0) {
            await routeRefreshWorkflow.refreshModelsAndRebuildRoutes();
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

        let targetUrl = '';
        const upstreamPath = `/${apiVersion}/models`;
        // 模型列表也受站点并发上限约束，读取完响应后才释放租约。
        const upstream = await runWithSurfaceSiteConcurrency(selected.site, async (siteBaseUrl) => {
          targetUrl = geminiGenerateContentTransformer.resolveModelsUrl(siteBaseUrl, apiVersion, selected.tokenValue);
          return fetch(targetUrl, { method: 'GET' });
        });
        const text = await readRuntimeResponseText(upstream);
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
          await tokenRouter.recordFailure(selected.channel.id, {
            status: upstream.status,
            errorText: text,
          }, selected.account.id, selected.sourceSnapshot);
          if (canRetryChannelSelection(retryCount, forcedChannelId)) {
            retryCount += 1;
            continue;
          }
          await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), upstreamPath);
          return reply.code(lastStatus).type(lastContentType).send(lastText);
        }

        let parsed: unknown;
        try {
          parsed = JSON.parse(text);
        } catch {
          await finalizeDebugSuccess(upstream.status, upstreamPath, buildSurfaceProxyDebugResponseHeaders(upstream), text);
          return reply.code(upstream.status).type(upstream.headers.get('content-type') || 'application/json').send(text);
        }
        const filtered = await filterGeminiListedModelsForPolicy(parsed, request);
        await finalizeDebugSuccess(upstream.status, upstreamPath, buildSurfaceProxyDebugResponseHeaders(upstream), filtered);
        return reply.code(upstream.status).send(filtered);
      } catch (error) {
        const failure = getSurfaceRequestFailure(error);
        if (!failure.isSiteConcurrencyBusy) {
          await tokenRouter.recordFailure(selected.channel.id, {
            status: failure.status,
            errorText: failure.message,
          }, selected.account.id, selected.sourceSnapshot);
        }
        lastStatus = failure.status;
        lastContentType = 'application/json';
        lastText = JSON.stringify({
          error: {
            message: failure.message,
            type: failure.isSiteConcurrencyBusy ? 'server_error' : 'upstream_error',
          },
        });
        if (canRetryChannelSelection(retryCount, forcedChannelId)) {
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
    const requestStartedAtMs = Date.now();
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
        rawUrl: request.raw.url || '',
        params: request.params as { geminiApiVersion?: string } | undefined,
      });
    const { apiVersion, modelActionPath, isStreamAction, requestedModel } = parsedPath;
    const isCountTokensAction = isGeminiCliDownstream
      ? options?.action === 'countTokens'
      : modelActionPath.endsWith(':countTokens');
    const rawUrl = request.raw.url || '';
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
    const downstreamHeaders = withoutConnectionHeaders(request.headers);
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    const downstreamPath = resolveDownstreamPath(request);
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body: request.body,
    });
    const debugTrace = await startSurfaceProxyDebugTrace({
      downstreamPath,
      clientKind: clientContext.clientKind,
      sessionId: clientContext.sessionId || null,
      traceHint: clientContext.traceHint || null,
      requestedModel,
      requestHeaders: request.headers as Record<string, unknown>,
      requestBody: request.body,
    });
    const { finalizeDebugFailure, finalizeDebugSuccess } = createSurfaceDebugFinalizers(debugTrace);
    const excludeChannelIds: number[] = [];
    let retryCount = 0;
    let lastStatus = 503;
    let lastText = 'No available channels for this model';
    let lastContentType = 'application/json';

    while (retryCount <= getProxyMaxChannelRetries()) {
      const selected = forcedChannelId !== null
        ? (retryCount === 0
          ? await tokenRouter.selectPreferredChannel(requestedModel, forcedChannelId, policy, excludeChannelIds)
          : null)
        : (retryCount === 0
          ? await tokenRouter.selectChannel(requestedModel, policy)
          : await tokenRouter.selectNextChannel(requestedModel, excludeChannelIds, policy));
      if (!selected) {
        const noChannelMessage = buildForcedChannelUnavailableMessage(forcedChannelId);
        if (forcedChannelId !== null) {
          lastStatus = 503;
          lastContentType = 'application/json';
          lastText = JSON.stringify({
            error: {
              message: noChannelMessage,
              type: 'server_error',
            },
          });
        }
        await writeNoChannelProxyLog({
          warningScope: 'gemini',
          downstreamTransport: 'http',
          modelRequested: requestedModel,
          downstreamPath,
          errorMessage: noChannelMessage,
          retryCount,
          requestStartedAtMs,
          isStream: isStreamAction,
          clientContext,
          downstreamApiKeyId,
        });
        await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), null);
        return reply.code(lastStatus).type(lastContentType).send(lastText);
      }

      excludeChannelIds.push(selected.channel.id);
      await safeUpdateSurfaceProxyDebugSelection(debugTrace, {
        stickySessionKey: null,
        stickyHitChannelId: null,
        selectedChannelId: selected.channel.id,
        selectedRouteId: selected.channel.routeId,
        selectedAccountId: selected.account.id,
        selectedSiteId: selected.site.id,
        selectedSitePlatform: selected.site.platform,
      });

      const actualModel = selected.actualModel || requestedModel;
      const startTime = Date.now();
      const dispatchTrace = new ProxyDispatchTrace();
      const attemptLog = {
        dispatchTrace, downstreamTransport: 'http' as const,
        warningScope: 'gemini', selected, modelRequested: requestedModel, modelActual: actualModel,
        retryCount, downstreamPath, clientContext, isStream: isStreamAction,
        downstreamApiKeyId,
        requestStartedAtMs: startTime,
        recordDownstreamCost: (cost: number) => recordDownstreamCostUsage(request, cost),
      };
      const isInternalGemini = isAntigravityPlatform(selected.site.platform);
      const isDirectGeminiFamily = isDirectGeminiFamilyPlatform(selected.site.platform);
      const body = isGeminiCliDownstream ? unwrapGeminiCliRequest(request.body) : request.body;
      const normalizedBody = isCountTokensAction
        ? geminiGenerateContentTransformer.inbound.normalizeCountTokensRequest(body, actualModel, isInternalGemini)
        : geminiGenerateContentTransformer.inbound.normalizeRequest(body, actualModel, isDirectGeminiFamily ? 'gemini' : 'compatible');
      let oauth = getOauthInfoFromAccount(selected.account);
      const firstByteTimeoutMs = Math.max(0, Math.trunc(config.proxyFirstByteTimeoutSec * 1000));
      let upstreamPath = '';
      const responseDecision = (upstream: Parameters<typeof decideOriginalResponse>[0]['upstream'], path: string) =>
        decideOriginalResponse({
          selected, downstreamPath, upstreamPath: path, upstream, session: isInternalGemini || isGeminiCliDownstream,
          shape: !isStreamAction ? 'json' : wantsSseEnvelope ? 'sse' : 'array',
        });
      const lifecycle = getCurrentRequestLifecycle();
      let upstreamHeaders: { get(name: string): string | null } | null = null;
      let firstByteLatencyMs: number | null = null;
      let parsedUsage = parseProxyUsage(null);
      let upstreamUsagePresent = false;
      let streamStarted = false;
      let settled = false;
      const writeStream = (line: string, contentType = 'text/event-stream; charset=utf-8', status = 200) => {
        if (lifecycle?.signal.aborted || reply.raw.destroyed) return;
        if (!streamStarted) {
          streamStarted = true;
          reply.hijack();
          reply.raw.statusCode = status;
          reply.raw.setHeader('Content-Type', contentType);
        }
        reply.raw.write(line);
      };

      // 首段前的读取错误交回通道循环，已经计量的事件仍属于本次尝试。
      const settle = async (status: number, message?: string, options?: {
        busy?: boolean; timedOut?: boolean; transport?: 'http' | 'sse'; channelError?: string; unconfirmedStream?: string;
      }) => {
        settled = true;
        if (streamStarted) lifecycle?.terminate(message ? 'upstream_error' : 'completed');
        const abort = getCurrentRequestLifecycle()?.signal.reason;
        const stopped = abort instanceof LogicalRequestError;
        const failure = stopped ? abort.message : message;
        const httpStatus = stopped ? abort.statusCode : status;
        const latencyMs = Date.now() - startTime;
        if (failure !== undefined && !stopped && !options?.busy) {
          await runProxyBestEffort('gemini', 'record channel failure', () =>
            tokenRouter.recordFailure(selected.channel.id, { status: httpStatus, errorText: options?.channelError || failure },
              selected.account.id, selected.sourceSnapshot));
        }
        await recordMeteredSurfaceOutcome({
          ...attemptLog, downstreamTransport: options?.transport ?? (streamStarted ? 'sse' : 'http'),
          parsedUsage, upstreamUsagePresent, upstreamHeaders, downstreamEnded: reply.raw.writableEnded,
          httpStatus, latencyMs, upstreamPath: upstreamPath || null, firstByteLatencyMs, failure,
          attemptTimedOut: options?.timedOut, unconfirmedStream: options?.unconfirmedStream,
        });
        return { failure, httpStatus };
      };

      const interruptStream = (error: unknown) => {
        const result = handleSurfaceStreamReadError(error, reply.raw.headersSent);
        if (streamStarted) {
          // 代理主动断开会触发 close，先固定已观察到的原因，避免反记为客户端取消。
          lifecycle?.terminate('upstream_error');
          reply.raw.destroy();
        }
        return result.errorMessage;
      };

      try {
        if (isDirectGeminiFamily) {
          await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
            decisionSummary: {
              retryCount,
              pathKind: 'direct-gemini-family',
              isInternalGemini,
              isCountTokensAction,
              isStreamAction,
            },
          });

          const actualModelAction = modelActionPath.replace(
            /^models\/[^:]+/,
            isCountTokensAction && actualModel.startsWith('models/') ? actualModel : `models/${actualModel}`,
          );
          const internalGeminiAction = resolveAntigravityProviderAction(
            isCountTokensAction ? 'countTokens' : undefined,
            isStreamAction,
            actualModel,
          );
          upstreamPath = isInternalGemini
            ? googleInternalPath(internalGeminiAction)
            : resolveUpstreamPath(apiVersion, actualModelAction);
          const query = new URLSearchParams(request.query as Record<string, string>);
          if (isGeminiCliDownstream && isStreamAction) query.set('alt', 'sse');
          const channelProxyUrl = resolveChannelProxyUrl(selected.site, selected.account.extraConfig);
          const buildDirectDispatchState = (siteApiBaseUrl = selected.site.url, retryReason?: 'oauth_refresh') => {
            const processedBody = isInternalGemini
              ? (
                isCountTokensAction
                  ? { request: normalizedBody }
                  : wrapGeminiCliRequest({
                    modelName: actualModel,
                    projectId: oauth?.projectId || '',
                    request: normalizedBody as Record<string, unknown>,
                  })
              )
              : normalizedBody;
            const processedHeaders: Record<string, string> = isInternalGemini
              ? {
                'Content-Type': 'application/json',
                ...(internalGeminiAction === 'streamGenerateContent' ? { Accept: 'text/event-stream' } : {}),
                Authorization: `Bearer ${selected.tokenValue}`,
                ...buildSurfaceProviderHeaders(selected.account, downstreamHeaders),
              }
              : {
                'Content-Type': 'application/json',
              };
            const outgoing = prepareOriginalRequest<ProxyPost>({
              path: upstreamPath, headers: processedHeaders, body: processedBody, retryReason,
            }, {
              request, selected, downstreamPath, requestedModel, model: actualModel,
              session: isInternalGemini || isGeminiCliDownstream,
            });
            const { body: requestBody, headers: requestHeaders } = outgoing;
            const preserve = outgoing.requestBody === 'original' || outgoing.requestBody === 'model';
            let targetUrl = isInternalGemini
              ? `${siteApiBaseUrl}${upstreamPath}`
              : geminiGenerateContentTransformer.resolveActionUrl(
                siteApiBaseUrl,
                apiVersion,
                actualModelAction,
                selected.tokenValue,
                preserve ? '' : query.toString(),
              );
            if (preserve) {
              const target = new URL(targetUrl);
              const params = request.query as Record<string, string | string[]>;
              for (const name of ['alt', 'fields', 'prettyPrint', '$.xgafv']) {
                const values = params[name];
                if (values === undefined) continue;
                target.searchParams.delete(name);
                for (const value of Array.isArray(values) ? values : [values]) target.searchParams.append(name, value);
              }
              targetUrl = target.href;
            }
            const runtimeExecutor = isInternalGemini ? 'antigravity' : 'default';

            return {
              requestBody,
              requestHeaders,
              targetUrl,
              runtimeExecutor,
              dispatch: (signal?: AbortSignal) => (
                isInternalGemini
                  ? dispatchRuntimeRequest({
                    dispatchTrace,
                    siteUrl: selected.site.url,
                    targetUrl,
                    signal,
                    request: {
                      ...outgoing,
                      endpoint: 'chat',
                      runtime: {
                        executor: 'antigravity',
                        geminiEnvelope: 'gemini-cli',
                        modelName: actualModel,
                        stream: isStreamAction,
                        oauthProjectId: oauth?.projectId || null,
                        action: internalGeminiAction,
                      },
                    },
                    buildInit: (_requestUrl, requestForFetch) => buildSurfacePostInit(selected.site, requestForFetch, channelProxyUrl),
                  })
                  : dispatchTrace.fetch(upstreamPath, targetUrl, {
                    ...(preserve
                      ? buildSurfacePostInit(selected.site, outgoing, channelProxyUrl)
                      : { method: 'POST', headers: requestHeaders, body: serializeProxyRequest(outgoing) }),
                    signal,
                  }, retryReason, outgoing.requestBody)
              ),
            };
          };

          let directDispatchState!: ReturnType<typeof buildDirectDispatchState>;
          const dispatchWithObservedFirstByte = async () => fetchWithObservedFirstByte(
            (signal) => directDispatchState.dispatch(signal),
            {
              firstByteTimeoutMs,
              startedAtMs: Date.now(),
            },
          );
          let recoverApplied = false;
          // 原生 Gemini 请求在响应消费结束前持有站点租约，流式响应因此会正确占用槽位。
          const upstream = await runWithSurfaceSiteConcurrency(selected.site, async (siteBaseUrl) => {
            directDispatchState = buildDirectDispatchState(siteBaseUrl);
            let response = await dispatchWithObservedFirstByte();
            if (response.status === 401 && oauth) {
              try {
                const revision = selected.sourceSnapshot?.accountIdentityRevision ?? selected.account.identityRevision;
                const refreshed = await refreshOauthAccessTokenSingleflight(selected.account.id, revision);
                if (revision !== undefined && refreshed.identityRevision !== revision) throw new Error('OAuth 连接身份已变更');
                // 刷新成功后取消旧响应，避免旧响应继续占用上游连接。
                await response.body?.cancel();
                selected.tokenValue = refreshed.accessToken;
                selected.account = {
                  ...selected.account,
                  accessToken: refreshed.accessToken,
                  extraConfig: refreshed.extraConfig,
                };
                oauth = getOauthInfoFromAccount(selected.account);
                directDispatchState = buildDirectDispatchState(siteBaseUrl, 'oauth_refresh');
                response = await dispatchWithObservedFirstByte();
                recoverApplied = true;
              } catch (error) {
                console.warn('[proxy/gemini] OAuth refresh recovery failed', error);
              }
            }
            return response;
          });
          firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;
          upstreamHeaders = upstream.headers;
          const contentType = upstream.headers.get('content-type') || 'application/json';
          const responseHeaders = buildSurfaceProxyDebugResponseHeaders(upstream);
          const decision = responseDecision(upstream, upstreamPath);
          let responseMode = decision;
          const debugAttempt = (responseBody: unknown, rawErrorText: string | null) =>
            safeInsertSurfaceProxyDebugAttempt(debugTrace, {
              attemptIndex: retryCount,
              endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
              requestPath: upstreamPath,
              targetUrl: directDispatchState.targetUrl,
              runtimeExecutor: directDispatchState.runtimeExecutor,
              requestHeaders: directDispatchState.requestHeaders,
              requestBody: directDispatchState.requestBody,
              responseStatus: upstream.status,
              responseHeaders, responseBody, rawErrorText,
              recoverApplied,
              downgradeDecision: false,
              downgradeReason: null,
              memoryWrite: responseDebugDecision(responseMode),
            });
          const state = geminiStream.createStreamState();
          const envelope = { upstream: isInternalGemini, downstream: isGeminiCliDownstream };
          const captureUsage = () => {
            parsedUsage = parseProxyUsage(state);
            upstreamUsagePresent = hasProxyUsagePayload(state);
          };
          if (!upstream.ok) {
            lastStatus = upstream.status;
            lastContentType = contentType;
            lastText = await readRuntimeResponseText(upstream);
            let payload: unknown;
            try {
              payload = JSON.parse(lastText);
            } catch {
              // 非 JSON 错误按原始响应类型返回。
            }
            if (!isCountTokensAction) {
              if (payload !== undefined) geminiStream.serializeUpstreamJsonPayload(state, payload, true, envelope);
              else if (geminiStream.isSseContentType(contentType)) geminiStream.consumeUpstreamSseBuffer(state, lastText, envelope, true);
              captureUsage();
            }
            await debugAttempt(payload === undefined ? lastText || null : payload, lastText);
            // 允许换通道时，若再无可用通道，入口会按 lastContentType 原样回送本次错误。
            // 实际重试仍在写日志之后判定，以便响应期间的取消和超时继续生效。
            const returnsRawStream = geminiStream.isSseContentType(contentType)
              && (payload === undefined || canRetryChannelSelection(retryCount, forcedChannelId));
            await settle(lastStatus, lastText, {
              transport: returnsRawStream ? 'sse' : 'http',
              timedOut: getObservedResponseMeta(upstream)?.timedOutBeforeFirstByte,
            });
            if (canRetryChannelSelection(retryCount, forcedChannelId)) {
              retryCount += 1;
              continue;
            }

            if (payload === undefined) {
              await finalizeDebugFailure(lastStatus, lastText, upstreamPath);
              return reply.code(lastStatus).type(lastContentType).send(lastText);
            }
            await finalizeDebugFailure(lastStatus, payload, upstreamPath);
            return reply.code(lastStatus).send(payload);
          }

          let failure: string | undefined;
          let responsePayload: unknown;
          let debugBody: unknown;
          let rawJson: string | undefined;
          let preserveEmpty = false;
          const aggregateStream = isInternalGemini && !isStreamAction && internalGeminiAction === 'streamGenerateContent';
          const forwarded = isStreamAction && decision.mode === 'original'
            ? await forwardOriginalStream(reply, upstream, decision)
            : undefined;
          const originalStream = forwarded?.fallback === undefined ? forwarded : undefined;
          if (originalStream) {
            streamStarted = originalStream.started;
            parsedUsage = originalStream.parsedUsage;
            upstreamUsagePresent = originalStream.upstreamUsagePresent;
            failure = originalStream.failure;
            if ('retryable' in originalStream) throw new Error(failure);
            debugBody = {
              stream: true, usage: parsedUsage, ...(failure && { error: failure }),
              ...(originalStream.unconfirmed && { observation: originalStream.unconfirmed }),
            };
          } else if (geminiStream.isSseContentType(contentType)) {
            const aggregate = aggregateStream ? geminiStream.createAggregateState() : undefined;
            const captureChunks = debugTrace?.options.captureStreamChunks === true;
            let raw = '';
            try {
              await geminiStream.readUpstreamSse({
                reader: getRuntimeResponseReader(upstream), state, envelope,
                aggregate,
                write: aggregate ? undefined : (line) => writeStream(line, contentType, upstream.status),
                capture: captureChunks ? (text) => { raw += text; } : undefined,
              });
              failure = geminiStream.getStreamFailure(state);
            } catch (error) {
              failure = interruptStream(error);
            } finally {
              captureUsage();
            }
            if (aggregate && !failure) {
              responsePayload = geminiStream.serializeAggregateForDownstream(aggregate, isGeminiCliDownstream);
            }
            debugBody = captureChunks ? raw : { stream: true, usage: parsedUsage, ...(failure && { error: failure }) };
          } else {
            const original = decision.mode === 'original' && !isStreamAction;
            const raw = forwarded?.fallback ?? await readRuntimeResponseText(upstream, { preserveUtf8: original, strict: original });
            const result = geminiStream.resolveUpstreamBody({
              raw: original ? raw.replace(/^\uFEFF/, '') : raw, contentType, state, envelope,
              aggregate: aggregateStream, countTokens: isCountTokensAction,
            });
            if (result.sse) dispatchTrace.markSse();
            captureUsage();
            responsePayload = result.payload;
            preserveEmpty = !!result.empty;
            failure = preserveEmpty ? detectProxyFailure({ rawText: '', usage: parsedUsage })?.reason : result.failure;
            if (forwarded || (original && Array.isArray(responsePayload))) responseMode = { mode: 'shape' };
            if (responseMode.mode === 'original') {
              const invalid = originalJsonFailure(responsePayload);
              if (invalid) {
                preserveEmpty = false;
                failure ??= invalid.reason;
              }
              rawJson = raw;
            } else {
              rawJson = result.rawJson;
            }
            debugBody = responsePayload ?? raw;
          }

          const outcome = await settleOriginalStream(originalStream, () => settle(failure ? 502 : upstream.status, failure, {
            transport: originalStream && !wantsSseEnvelope ? 'http' : undefined,
            unconfirmedStream: originalStream?.unconfirmed,
          }));
          await debugAttempt(debugBody, outcome.failure ?? null);
          if (outcome.failure) {
            await finalizeDebugFailure(streamStarted ? upstream.status : outcome.httpStatus, debugBody, upstreamPath, responseHeaders);
          } else {
            await finalizeDebugSuccess(upstream.status, upstreamPath, responseHeaders, responsePayload ?? debugBody);
          }
          if (streamStarted) {
            if (!reply.raw.destroyed && !reply.raw.writableEnded) reply.raw.end();
            return;
          }
          if (lifecycle?.signal.aborted) return;
          if (failure && !preserveEmpty) return reply.code(502).send(invalidResponse);
          if (!failure && rawJson !== undefined && responseMode.mode === 'original') {
            return sendOriginalJson(reply, upstream, responseMode, rawJson);
          }
          if (rawJson !== undefined) return reply.code(upstream.status).type('application/json').send(rawJson);
          return reply.code(upstream.status).send(responsePayload);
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
          accountId: selected.account.id,
          identityRevision: selected.sourceSnapshot?.accountIdentityRevision ?? selected.account.identityRevision,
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
            oauthProvider: oauth?.provider,
            oauthProjectId: oauth?.projectId,
            siteId: selected.site.id,
            sitePlatform: selected.site.platform,
            siteUrl: selected.site.url,
            openaiBody: openAiBody,
            downstreamFormat: 'openai',
            forceNormalizeClaudeBody: requestOptions.forceNormalizeClaudeBody,
            downstreamHeaders,
            providerHeaders: buildSurfaceProviderHeaders(selected.account, downstreamHeaders),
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
            dispatchTrace,
            request: compatibilityRequest,
            buildInit: (_requestUrl, requestForFetch) => buildSurfacePostInit(selected.site, requestForFetch, channelProxyUrl),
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
          dispatchRequest,
        });
        const debugAttemptBase = reserveSurfaceProxyDebugAttemptBase(debugTrace, endpointCandidates.length);
        const endpointResult = await executeEndpointFlow({
          siteUrl: selected.site.url,
          disableCrossProtocolFallback: config.disableCrossProtocolFallback,
          firstByteTimeoutMs,
          endpointCandidates,
          buildRequest: (endpoint) => buildEndpointRequest(endpoint),
          prepareRequest: (built) => prepareOriginalRequest(built, {
            request, selected, downstreamPath, requestedModel, model: actualModel, session: isGeminiCliDownstream,
          }),
          dispatchRequest,
          tryRecover: endpointStrategy.tryRecover,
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
              memoryWrite,
            });
          },
          onAttemptSuccess: async (ctx) => {
            const memoryWrite = recordUpstreamEndpointSuccess({
              ...endpointRuntimeContext,
              requestPath: ctx.request.path,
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
              memoryWrite: responseDebugDecision(responseDecision(ctx.response, ctx.request.path), memoryWrite),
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
          const payload = { error: { message: endpointResult.errText, type: 'upstream_error' } };
          lastText = JSON.stringify(payload);
          const errorPayload = parseJsonSafe(endpointResult.rawErrText ?? '');
          parsedUsage = parseProxyUsage(errorPayload);
          upstreamUsagePresent = hasProxyUsagePayload(errorPayload);
          await settle(lastStatus, endpointResult.errText, {
            channelError: endpointResult.rawErrText, timedOut: endpointResult.attemptTimedOut,
          });
          if (canRetryChannelSelection(retryCount, forcedChannelId)) {
            retryCount += 1;
            continue;
          }
          await finalizeDebugFailure(lastStatus, payload, null);
          return reply.code(lastStatus).type(lastContentType).send(lastText);
        }

        upstreamPath = endpointResult.upstreamPath;
        const upstream = endpointResult.upstream;
        firstByteLatencyMs = getObservedResponseMeta(upstream)?.firstByteLatencyMs ?? null;
        upstreamHeaders = upstream.headers;
        if (isStreamAction && geminiStream.isSseContentType(upstream.headers.get('content-type'))) {
          const frames: unknown[] = [];
          let failure: string | undefined;
          let readFailed = false;
          try {
            await geminiGenerateContentTransformer.compatibility.streamCompatibleGemini({
              model: actualModel,
              reader: getRuntimeResponseReader(upstream),
              onPayload(payload) {
                upstreamUsagePresent ||= hasProxyUsagePayload(payload);
                parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(payload));
              },
              usage: () => upstreamUsagePresent ? parsedUsage : undefined,
              write(payload) {
                if (wantsSseEnvelope) writeStream(geminiStream.serializeSsePayload(isGeminiCliDownstream ? { response: payload } : payload));
                else frames.push(payload);
              },
              onReadError() { readFailed = true; },
              onUpstreamError(message) {
                if (wantsSseEnvelope) writeStream(geminiStream.serializeSsePayload({ error: { code: 502, status: 'INTERNAL', message } }));
              },
            });
          } catch (error) {
            failure = readFailed ? interruptStream(error)
              : error instanceof Error ? error.message : 'Upstream stream failed';
          }
          const outcome = await settle(failure ? 502 : upstream.status, failure);
          const headers = buildSurfaceProxyDebugResponseHeaders(upstream);
          const body = { stream: true, usage: parsedUsage };
          if (outcome.failure) {
            await finalizeDebugFailure(outcome.httpStatus, { ...body, error: outcome.failure }, upstreamPath, headers);
          } else {
            await finalizeDebugSuccess(upstream.status, upstreamPath, headers, body);
          }
          if (lifecycle?.signal.aborted) return;
          if (!streamStarted) return failure ? reply.code(502).send(invalidResponse) : reply.code(upstream.status).send(frames);
          if (!reply.raw.destroyed && !reply.raw.writableEnded) reply.raw.end();
          return;
        }
        const rawText = await readRuntimeResponseText(upstream);
        let upstreamData: unknown;
        try {
          upstreamData = JSON.parse(rawText);
        } catch {
          await settle(502, invalidResponse.error.message);
          await finalizeDebugFailure(502, invalidResponse, upstreamPath);
          return reply.code(502).send(invalidResponse);
        }
        parsedUsage = parseProxyUsage(upstreamData);
        upstreamUsagePresent = hasProxyUsagePayload(upstreamData);
        const normalizedFinal = normalizeUpstreamFinalResponse(upstreamData, actualModel, rawText);
        const geminiResponse = geminiGenerateContentTransformer.compatibility.serializeNormalizedFinalToGemini({
          normalized: normalizedFinal,
          usage: {
            promptTokens: parsedUsage.promptTokens,
            completionTokens: parsedUsage.completionTokens,
            totalTokens: parsedUsage.totalTokens,
          },
        });
        await settle(upstream.status, undefined, { transport: wantsSseEnvelope ? 'sse' : 'http' });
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
            .send(geminiGenerateContentTransformer.stream.serializeSsePayload(downstreamPayload));
        }
        return reply.code(upstream.status).send(downstreamPayload);
      } catch (error) {
        // 记账及响应收尾失败不能把已经发送的正文移交给下一个通道。
        if (settled || streamStarted) throw error;
        const failure = getSurfaceRequestFailure(error);
        const outcome = await settle(failure.status, failure.message, {
          busy: failure.isSiteConcurrencyBusy, timedOut: failure.attemptTimedOut,
        });
        lastStatus = outcome.httpStatus;
        lastContentType = 'application/json';
        lastText = JSON.stringify({
          error: {
            message: outcome.failure,
            type: failure.isSiteConcurrencyBusy ? 'server_error' : 'upstream_error',
          },
        });
        if (lifecycle?.signal.aborted) {
          await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), upstreamPath || null);
          return;
        }
        if (canRetryChannelSelection(retryCount, forcedChannelId)) {
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), upstreamPath || null);
        return reply.code(lastStatus).type(lastContentType).send(lastText);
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
