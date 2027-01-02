import { executeConversationEndpoints } from './conversationEndpoints.js';
import { decideOriginalResponse, originalJsonFailure, responseDebugDecision, sendOriginalJson } from '../originalResponse.js';
import { forwardOriginalStream, settleOriginalStream } from './originalResponseStream.js';
import { prepareOriginalAntigravityRequest, prepareOriginalRequest } from '../originalRequest.js';
import { usesPlainApiKey } from '../originalContent.js';
import { normalizePlatformAlias } from '../../../shared/platformIdentity.js';
import { channelProtocolSupport, isDirectGeminiFamilyPlatform } from '../../services/channelProtocolSupport.js';
import { getCachedModelEndpointTypes } from '../../services/modelPricingService.js';
import { applyPayloadRules, matchesPayloadRules } from '../../services/payloadRules.js';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import { getCurrentRequestLifecycle, LogicalRequestError } from '../logicalRequestLifecycle.js';
import { withoutConnectionHeaders } from '../../shared/headers.js';
import { isRecord, parseJsonSafe } from '../../shared/values.js';
import { fetch } from 'undici';
import { getProxyAuthContext } from '../../middleware/auth.js';
import { config } from '../../config.js';
import { captureGeminiUsage, captureProxyUsage } from '../../services/proxyUsageParser.js';
import { tokenRouter, type SelectedChannel } from '../../services/tokenRouter.js';
import * as routeRefreshWorkflow from '../../services/routeRefreshWorkflow.js';
import { getOauthInfoFromAccount } from '../../services/oauth/oauthAccount.js';
import { refreshOauthAccessTokenSingleflight } from '../../services/oauth/refreshSingleflight.js';
import { resolveChannelProxyUrl } from '../../services/siteProxy.js';
import { getDownstreamRoutingPolicy, recordDownstreamCostUsage } from '../../services/downstreamPolicyService.js';
import { createEndpointRecovery, isEndpointNotFoundFailure, type BuiltEndpointRequest } from '../orchestration/endpointFlow.js';
import { buildUpstreamEndpointRequest } from '../../services/upstreamRequestBuilder.js';
import { resolveUpstreamEndpointCandidates } from '../../services/upstreamEndpointDerivation.js';
import { getUpstreamEndpointRuntimeStateSnapshot } from '../../services/upstreamEndpointRuntimeMemory.js';
import {
  geminiGenerateContentTransformer,
} from '../../transformers/gemini/generate-content/index.js';
import { createChatEndpointStrategy } from '../../transformers/shared/chatEndpointStrategy.js';
import { normalizeUpstreamFinalResponse } from '../../transformers/shared/normalized.js';
import { googleInternalPath } from '../providers/googleInternalPath.js';
import { resolveAntigravityProviderAction } from '../providers/antigravityRuntime.js';
import {
  geminiCliRequestedModel,
  unwrapGeminiCliRequest,
  wrapGeminiCliRequest,
} from '../../transformers/gemini/generate-content/cliBridge.js';
import { dispatchRuntimeRequest } from '../executors/runtimeExecutor.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import { summarizeConversationFileInputsInOpenAiBody } from '../capabilities/conversationFileCapabilities.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../executors/types.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta } from '../firstByteTimeout.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { isProxyRequestParameterError } from '../../services/proxyRetryPolicy.js';
import {
  buildSurfaceProxyDebugResponseHeaders,
  parseSurfaceProxyDebugTextPayload,
  reserveSurfaceProxyDebugAttemptBase,
  safeInsertSurfaceProxyDebugAttempt,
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
  withConversationProtocol,
  selectProxyChannelForAttempt,
  canRetryChannelSelection,
  getTesterForcedChannelId,
} from '../channelSelection.js';
import { runProxyBestEffort } from '../proxyAccounting.js';
import {
  createGeminiModelPages, filterGeminiListedModels, geminiListCandidates,
  readRouteAwareGeminiModels, selectGeminiListSource,
} from './geminiModelList.js';

const geminiStream = geminiGenerateContentTransformer.stream;

const invalidResponse = {
  error: { code: 502, status: 'INTERNAL', message: 'Invalid Gemini upstream response' },
};

function isAntigravityPlatform(platform: string): boolean {
  return platform.trim().toLowerCase() === 'antigravity';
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

function isGeminiGateway(platform: string) {
  return platform === 'new-api' || platform === 'sub2api';
}

function canTryOriginalGemini(selected: SelectedChannel, modelName: string, requestedModel: string) {
  const { site, account } = selected;
  if (!site.preserveOriginalContent || !usesPlainApiKey(selected)) return false;
  if (matchesPayloadRules({ rules: config.payloadRules, protocol: site.platform, siteId: site.id, modelName, requestedModel })) return false;
  const platform = normalizePlatformAlias(site.platform);
  const support = selected.protocolSupport ?? channelProtocolSupport({
    platform, supportedEndpointTypes: getCachedModelEndpointTypes({ site, account, modelName }),
  }, 'gemini');
  if (support !== 'unknown') return support === 'supported';
  // 这两种网关提供公开的 Gemini 路径，但不是所有版本或模型都在目录里声明端点。
  return isGeminiGateway(platform);
}

export async function geminiProxyRoute(app: FastifyInstance) {
  const pages = createGeminiModelPages();
  const listModels = async (request: FastifyRequest, reply: FastifyReply) => {
    const apiVersion = geminiGenerateContentTransformer.resolveProxyApiVersion(
      request.params as { geminiApiVersion?: string } | undefined,
    );
    const query = request.query as { pageSize?: string; pageToken?: string };
    const keyId = getProxyAuthContext(request)?.keyId ?? null;
    const page = query.pageToken ? pages.read(query.pageToken, apiVersion, keyId) : undefined;
    if ((query.pageToken !== undefined && !page)
      || (query.pageSize !== undefined && (typeof query.pageSize !== 'string'
        || !/^\d+$/.test(query.pageSize) || !Number.isSafeInteger(Number(query.pageSize))))) {
      return reply.code(400).send({ error: { message: 'Invalid pageSize or expired pageToken', type: 'invalid_request_error' } });
    }
    const policy = withConversationProtocol(getDownstreamRoutingPolicy(request), 'gemini');
    let candidates = page ? [] : await geminiListCandidates(policy);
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
    let canRefresh = !page && forcedChannelId === null;
    let retryCount = 0;
    let lastStatus = 503;
    let lastText = JSON.stringify({ error: {
      message: page ? 'Gemini model list source is unavailable. Restart pagination.'
        : forcedChannelId !== null ? buildForcedChannelUnavailableMessage(forcedChannelId, policy.protocolRouting)
          : 'No available channels for Gemini models',
      type: 'server_error',
    } });
    let lastContentType = 'application/json';

    while (retryCount <= getProxyMaxChannelRetries()) {
      const source = await selectGeminiListSource(candidates, policy, excludeChannelIds, forcedChannelId, page);
      // 账户的内部模型发现与公开列表使用不同的契约，只读取已授权的本地目录。
      const localPage = source && !source.init
        ? await readRouteAwareGeminiModels(candidates, policy, Number(query.pageSize), page && 'offset' in page ? page : undefined)
        : null;
      if (!source || (!page && localPage?.models.length === 0)) {
        if (canRefresh && retryCount === 0) {
          canRefresh = false;
          await runProxyBestEffort('gemini', 'refresh model list', () => routeRefreshWorkflow.refreshModelsAndRebuildRoutes());
          candidates = await geminiListCandidates(policy);
          continue;
        }
        await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), null);
        return reply.code(lastStatus).type(lastContentType).send(lastText);
      }
      const { selected } = source;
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

      let baseUrl = '';
      try {
        if (localPage) {
          const payload = {
            models: localPage.models,
            ...(localPage.next ? { nextPageToken: pages.save(apiVersion, keyId, source, localPage.next) } : {}),
          };
          await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
            decisionSummary: {
              retryCount,
              pathKind: 'route-aware-gemini-models',
            },
          });
          await finalizeDebugSuccess(200, null, { 'content-type': 'application/json' }, payload);
          return reply.code(200).send(payload);
        }

        let targetUrl = '';
        const pinned = page && 'upstreamToken' in page ? page : undefined;
        const upstreamPath = `/${apiVersion}/models`;
        // 模型列表也受站点并发上限约束，读取完响应后才释放租约。
        const upstream = await runWithSurfaceSiteConcurrency(selected.site, async (siteBaseUrl) => {
          baseUrl = siteBaseUrl;
          const url = new URL(geminiGenerateContentTransformer.resolveModelsUrl(siteBaseUrl, apiVersion));
          if (query.pageSize !== undefined) url.searchParams.set('pageSize', query.pageSize);
          if (pinned) url.searchParams.set('pageToken', pinned.upstreamToken);
          targetUrl = url.origin + url.pathname;
          return fetch(url.href, source.init);
        }, pinned?.baseUrl);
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
          responseBody: upstream.ok ? null : parseSurfaceProxyDebugTextPayload(text),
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
          const invalidPagination = (query.pageSize !== undefined || pinned !== undefined)
            && isProxyRequestParameterError(upstream.status, text);
          if (!invalidPagination) {
            await tokenRouter.recordFailure(selected.channel.id, {
              status: upstream.status,
              errorText: text,
            }, selected.account.id, selected.sourceSnapshot);
            if (!page && canRetryChannelSelection(retryCount, forcedChannelId)) {
              retryCount += 1;
              continue;
            }
          }
          await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), upstreamPath);
          return reply.code(lastStatus).type(lastContentType).send(lastText);
        }

        const { models, nextPageToken } = await filterGeminiListedModels(parseJsonSafe(text), policy);
        const filtered = {
          models,
          ...(nextPageToken ? { nextPageToken: pages.save(apiVersion, keyId, source, {
            baseUrl, upstreamToken: nextPageToken,
          }) } : {}),
        };
        await finalizeDebugSuccess(upstream.status, upstreamPath, buildSurfaceProxyDebugResponseHeaders(upstream), filtered);
        return reply.code(upstream.status).send(filtered);
      } catch (error) {
        const failure = getSurfaceRequestFailure(error);
        if (!failure.isSiteConcurrencyBusy && !(page && !baseUrl)) {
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
        if (!page && canRetryChannelSelection(retryCount, forcedChannelId)) {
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
    cliAction?: 'generateContent' | 'streamGenerateContent' | 'countTokens',
  ) => {
    const requestStartedAtMs = Date.now();
    const rawUrl = request.raw.url || '';
    const isGeminiCliDownstream = cliAction !== undefined;
    const downstreamProtocol = isGeminiCliDownstream ? 'gemini-cli' : 'gemini';
    const path = isGeminiCliDownstream ? null : geminiGenerateContentTransformer.parseProxyRequestPath({
      rawUrl,
      params: request.params as { geminiApiVersion?: string } | undefined,
    });
    const apiVersion = path?.apiVersion ?? 'v1beta';
    const isCountTokensAction = path ? path.modelActionPath.endsWith(':countTokens') : cliAction === 'countTokens';
    const isStreamAction = path ? path.isStreamAction : cliAction === 'streamGenerateContent';
    const requestedModel = path ? path.requestedModel : geminiCliRequestedModel(request.body, isCountTokensAction);
    const wantsSseEnvelope = (
      isStreamAction
      && (isGeminiCliDownstream || /(?:^|[?&])alt=sse(?:&|$)/i.test(rawUrl))
    );
    if (!requestedModel) {
      return reply.code(400).send({
        error: { message: 'Gemini model path is required', type: 'invalid_request_error' },
      });
    }

    let policy = withConversationProtocol(getDownstreamRoutingPolicy(request), 'gemini');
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
      const { selected } = await selectProxyChannelForAttempt({
        requestedModel, downstreamPolicy: policy, excludeChannelIds, retryCount, forcedChannelId, refreshOnMiss: false,
      });
      if (!selected) {
        const noChannelMessage = buildForcedChannelUnavailableMessage(forcedChannelId, policy.protocolRouting);
        if (forcedChannelId !== null || (retryCount === 0 && policy.protocolRouting?.mode === 'strict')) {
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
      const native = isDirectGeminiFamilyPlatform(selected.site.platform)
        || selected.protocolSupport === 'supported';
      const tryOriginal = !native && !isGeminiCliDownstream && apiVersion === 'v1beta'
        && canTryOriginalGemini(selected, actualModel, requestedModel);
      const isDirectGeminiFamily = native || tryOriginal;
      const body = isGeminiCliDownstream ? unwrapGeminiCliRequest(request.body) : request.body;
      // normalizeRequest 会深拷贝生成配置，先在原始请求上检查输出约束。
      if (!isCountTokensAction) {
        const { validateOutputFormat } = geminiGenerateContentTransformer.inbound;
        const error = validateOutputFormat(body, isDirectGeminiFamily);
        if (error) {
          // 兼容端点都无法表达这份约束。后续只选原生通道，避免逐个跳过兼容通道耗尽重试次数。
          if (!isDirectGeminiFamily && !validateOutputFormat(body, true)
            && canRetryChannelSelection(retryCount, forcedChannelId)) {
            policy = { ...policy, protocolRouting: { ...policy.protocolRouting, protocol: 'gemini', mode: 'strict' } };
            lastStatus = error.statusCode;
            lastText = JSON.stringify(error.payload);
            lastContentType = 'application/json';
            retryCount += 1;
            continue;
          }
          await finalizeDebugFailure(error.statusCode, error.payload, null);
          return reply.code(error.statusCode).send(error.payload);
        }
      }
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
      let metering = captureProxyUsage();
      let replayable = true;
      const canChangeChannel = () => replayable && !metering.upstreamUsagePresent
        && canRetryChannelSelection(retryCount, forcedChannelId);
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
          ...metering, upstreamHeaders, downstreamEnded: reply.raw.writableEnded,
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
        direct: if (isDirectGeminiFamily) {
          const attemptIndex = reserveSurfaceProxyDebugAttemptBase(debugTrace, 1);
          await safeUpdateSurfaceProxyDebugCandidates(debugTrace, {
            decisionSummary: {
              retryCount,
              pathKind: 'direct-gemini-family',
              isInternalGemini,
              isCountTokensAction,
              isStreamAction,
            },
          });

          const resource = isCountTokensAction && actualModel.startsWith('models/') ? actualModel : `models/${actualModel}`;
          const actualModelAction = path
            ? path.modelActionPath.replace(/^models\/[^:]+/, () => resource)
            : `${resource}:${cliAction}`;
          const internalGeminiAction = resolveAntigravityProviderAction(
            isCountTokensAction ? 'countTokens' : undefined,
            isStreamAction,
            actualModel,
          );
          upstreamPath = isInternalGemini
            ? googleInternalPath(internalGeminiAction)
            : resolveUpstreamPath(apiVersion, actualModelAction);
          const queryIndex = rawUrl.indexOf('?');
          const query = new URLSearchParams(queryIndex < 0 ? '' : rawUrl.slice(queryIndex));
          if (isGeminiCliDownstream && isStreamAction) query.set('alt', 'sse');
          const channelProxyUrl = resolveChannelProxyUrl(selected.site, selected.account.extraConfig);
          // 原生生成不经过兼容端点的构建器。在封装登录项目之前，对 Gemini 正文应用同一份规则。
          const directBody = () => isCountTokensAction
            ? geminiGenerateContentTransformer.inbound.normalizeCountTokensRequest(body, actualModel, isInternalGemini)
            : applyPayloadRules({
              rules: config.payloadRules, protocol: selected.site.platform, siteId: selected.site.id,
              modelName: actualModel, requestedModel,
              payload: geminiGenerateContentTransformer.inbound.normalizeRequest(body, actualModel, 'gemini'),
            });
          const buildDirectRequest = (retryReason?: 'oauth_refresh'): BuiltEndpointRequest => {
            const target = { endpoint: 'chat' as const, path: upstreamPath, retryReason };
            const context = {
              request, selected, downstreamPath, requestedModel, model: actualModel,
              session: isInternalGemini || isGeminiCliDownstream,
            };
            if (!isInternalGemini) {
              return prepareOriginalRequest({
                ...target,
                headers: { 'Content-Type': 'application/json', 'x-goog-api-key': selected.tokenValue },
                body: directBody(),
              }, context);
            }
            const runtime = {
              executor: 'antigravity',
              geminiEnvelope: 'gemini-cli',
              modelName: actualModel,
              stream: isStreamAction,
              oauthProjectId: oauth?.projectId || null,
              action: internalGeminiAction,
            } as const;
            if (isGeminiCliDownstream && oauth?.provider === 'antigravity') {
              const original = prepareOriginalAntigravityRequest({ ...target, runtime }, context);
              if (original) return original;
            }
            const normalized = directBody();
            return prepareOriginalRequest({
              ...target, runtime,
              headers: {
                'Content-Type': 'application/json',
                ...(internalGeminiAction === 'streamGenerateContent' ? { Accept: 'text/event-stream' } : {}),
                Authorization: `Bearer ${selected.tokenValue}`,
                ...buildSurfaceProviderHeaders(selected.account, downstreamHeaders),
              },
              body: isCountTokensAction ? { request: normalized } : wrapGeminiCliRequest({
                modelName: actualModel,
                projectId: oauth?.projectId || '',
                request: normalized,
              }),
            }, context);
          };
          const buildDirectDispatchState = (siteApiBaseUrl = selected.site.url, retryReason?: 'oauth_refresh') => {
            const outgoing = buildDirectRequest(retryReason);
            const { body: requestBody, headers: requestHeaders } = outgoing;
            const preserve = outgoing.requestBody === 'original' || outgoing.requestBody === 'model';
            const search = preserve
              ? new URLSearchParams([...query].filter(([name]) => ['alt', 'fields', 'prettyPrint', '$.xgafv'].includes(name)))
              : query;
            // 地址池可保留网关的 OpenAI 入口 /v1，不能用它覆盖 Gemini 的版本。
            const baseUrl = (tryOriginal || preserve) && isGeminiGateway(normalizePlatformAlias(selected.site.platform))
              ? siteApiBaseUrl.replace(/\/v1$/i, '')
              : siteApiBaseUrl;
            const targetUrl = isInternalGemini
              ? `${siteApiBaseUrl}${upstreamPath}`
              : geminiGenerateContentTransformer.resolveActionUrl(baseUrl, apiVersion, actualModelAction, search);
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
                    request: outgoing,
                    buildInit: (_requestUrl, requestForFetch) => buildSurfacePostInit(selected.site, requestForFetch, channelProxyUrl),
                  })
                  : dispatchTrace.fetch(upstreamPath, targetUrl, {
                    ...buildSurfacePostInit(selected.site, outgoing, channelProxyUrl),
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
          const debugAttempt = (responseBody: unknown, rawErrorText: string | null, downgrade = false) =>
            safeInsertSurfaceProxyDebugAttempt(debugTrace, {
              attemptIndex,
              endpoint: isInternalGemini ? 'gemini-internal' : 'gemini-native',
              requestPath: upstreamPath,
              targetUrl: directDispatchState.targetUrl,
              runtimeExecutor: directDispatchState.runtimeExecutor,
              requestHeaders: directDispatchState.requestHeaders,
              requestBody: directDispatchState.requestBody,
              responseStatus: upstream.status,
              responseHeaders, responseBody, rawErrorText,
              recoverApplied,
              downgradeDecision: downgrade,
              downgradeReason: downgrade ? 'Gemini endpoint unavailable' : null,
              memoryWrite: responseDebugDecision(responseMode),
            });
          const state = geminiStream.createStreamState();
          const envelope = { upstream: isInternalGemini, downstream: isGeminiCliDownstream };
          const captureUsage = () => {
            metering = captureGeminiUsage(state.usage);
          };
          if (!upstream.ok) {
            lastStatus = upstream.status;
            lastContentType = contentType;
            // 错误响应也会报告生成结果或用量。完整读完之前不能再派发。
            replayable = false;
            const errorStream = geminiStream.isSseContentType(contentType);
            if (errorStream && !isCountTokensAction) {
              lastText = '';
              try {
                await geminiStream.readUpstreamSse({
                  reader: getRuntimeResponseReader(upstream), state, envelope,
                  capture: (text) => { lastText += text; },
                });
              } finally {
                captureUsage();
              }
            } else {
              lastText = await readRuntimeResponseText(upstream, { strict: true });
            }
            let payload: unknown;
            try {
              payload = JSON.parse(lastText);
            } catch {
              // 非 JSON 错误按原始响应类型返回。
            }
            if (!isCountTokensAction && payload !== undefined) {
              geminiStream.serializeUpstreamJsonPayload(state, payload, true, envelope);
              captureUsage();
              if (!metering.upstreamUsagePresent) metering = captureProxyUsage(payload);
            }
            // 账户执行器读到半截容量错误时只保留状态，不能按空正文再换一个通道。
            replayable = (!isInternalGemini || !!upstream.body)
              && !metering.upstreamUsagePresent && !state.completion.candidates.size && !state.completion.blocked
              && !state.completion.malformed;
            // Sub2API 的其他分组在转发前就拒绝 Gemini 路径，仍可能支持 Chat 或 Messages。
            const groupMismatch = lastStatus === 400 && normalizePlatformAlias(selected.site.platform) === 'sub2api'
              && isRecord(payload) && isRecord(payload.error) && payload.error.message === 'API key group platform is not gemini';
            // 只在原生路径明确不可用且没有用量时回退。原生专属输出格式不能通过转换丢弃。
            const downgrade = tryOriginal && replayable && !isCountTokensAction && !config.disableCrossProtocolFallback
              && !errorStream
              && (groupMismatch || isEndpointNotFoundFailure(lastStatus, lastText))
              && !geminiGenerateContentTransformer.inbound.validateOutputFormat(body, false);
            await debugAttempt(payload === undefined ? lastText || null : payload, lastText, downgrade);
            if (downgrade) {
              upstreamHeaders = null;
              firstByteLatencyMs = null;
              break direct;
            }
            // 允许换通道时，若再无可用通道，入口会按 lastContentType 原样回送本次错误。
            // 实际重试仍在写日志之后判定，以便响应期间的取消和超时继续生效。
            const returnsRawStream = errorStream && (payload === undefined || canChangeChannel());
            await settle(lastStatus, lastText, {
              transport: returnsRawStream ? 'sse' : 'http',
              timedOut: getObservedResponseMeta(upstream)?.timedOutBeforeFirstByte,
            });
            if (canChangeChannel()) {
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
            metering = { parsedUsage: originalStream.parsedUsage, upstreamUsagePresent: originalStream.upstreamUsagePresent };
            failure = originalStream.failure;
            if ('retryable' in originalStream) throw new Error(failure);
            debugBody = {
              stream: true, usage: metering.parsedUsage, ...(failure && { error: failure }),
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
            debugBody = captureChunks ? raw : { stream: true, usage: metering.parsedUsage, ...(failure && { error: failure }) };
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
            failure = preserveEmpty ? detectProxyFailure({ rawText: '', usage: metering.parsedUsage })?.reason : result.failure;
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
          body: geminiGenerateContentTransformer.inbound.normalizeRequest(body, actualModel, 'compatible'),
          modelName: actualModel,
          stream: isStreamAction,
        });
        const conversationFileSummary = summarizeConversationFileInputsInOpenAiBody(openAiBody);
        const requestCapabilities = {
          hasNonImageFileInput: conversationFileSummary.hasDocument,
          conversationFileSummary,
        };
        const endpointCandidates = await resolveUpstreamEndpointCandidates(
          {
            site: selected.site,
            account: selected.account,
          },
          actualModel,
          'openai',
          requestedModel,
          requestCapabilities,
          { protocolRouting: policy.protocolRouting, protocolSupport: selected.protocolSupport },
        );
        const endpointRuntimeContext = {
          accountId: selected.account.id,
          identityRevision: selected.sourceSnapshot?.accountIdentityRevision ?? selected.account.identityRevision,
          siteId: selected.site.id,
          modelName: actualModel,
          downstreamFormat: 'openai' as const,
          requestedModelHint: requestedModel,
          requestCapabilities,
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
            downstreamFormat: 'gemini',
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
        });
        const endpointResult = await executeConversationEndpoints({
          debugTrace, responseDecision,
          memory: endpointRuntimeContext,
          downgrade: null,
          siteUrl: selected.site.url,
          firstByteTimeoutMs,
          endpointCandidates,
          buildRequest: (endpoint) => buildEndpointRequest(endpoint),
          prepareRequest: (built) => prepareOriginalRequest(built, {
            request, selected, downstreamPath, requestedModel, model: actualModel, session: isGeminiCliDownstream,
          }),
          dispatchRequest,
          tryRecover: createEndpointRecovery(dispatchRequest, endpointStrategy.tryRecover),
          shouldDowngrade: endpointStrategy.shouldDowngrade,
        });
        if (!endpointResult.ok) {
          lastStatus = endpointResult.status;
          lastContentType = 'application/json';
          const payload = { error: { message: endpointResult.errText, type: 'upstream_error' } };
          lastText = JSON.stringify(payload);
          const errorPayload = parseJsonSafe(endpointResult.rawErrText ?? '');
          metering = captureProxyUsage(errorPayload, metering);
          await settle(lastStatus, endpointResult.errText, {
            channelError: endpointResult.rawErrText, timedOut: endpointResult.attemptTimedOut,
          });
          if (canChangeChannel()) {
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
                metering = captureProxyUsage(payload, metering);
              },
              usage: () => metering.upstreamUsagePresent ? metering.parsedUsage : undefined,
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
          const body = { stream: true, usage: metering.parsedUsage };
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
        metering = captureProxyUsage(upstreamData, metering);
        const invalid = originalJsonFailure(upstreamData);
        if (invalid) {
          await settle(invalid.status, invalid.reason);
          await finalizeDebugFailure(invalid.status, invalidResponse, upstreamPath);
          return reply.code(invalid.status).send(invalidResponse);
        }
        const normalizedFinal = normalizeUpstreamFinalResponse(upstreamData, actualModel);
        const geminiResponse = geminiGenerateContentTransformer.compatibility.serializeNormalizedFinalToGemini({
          normalized: normalizedFinal,
          usage: metering.upstreamUsagePresent ? metering.parsedUsage : undefined,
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
        if (canChangeChannel()) {
          retryCount += 1;
          continue;
        }
        await finalizeDebugFailure(lastStatus, parseSurfaceProxyDebugTextPayload(lastText), upstreamPath || null);
        return reply.code(lastStatus).type(lastContentType).send(lastText);
      }
    }
  };

  const generateContent = async (request: FastifyRequest, reply: FastifyReply) => handleGenerateContent(request, reply);
  app.get('/v1beta/models', listModels);
  app.get('/gemini/:geminiApiVersion/models', listModels);
  app.post('/v1beta/models/*', generateContent);
  app.post('/gemini/:geminiApiVersion/models/*', generateContent);
  app.post('/v1internal::generateContent', (request, reply) => handleGenerateContent(request, reply, 'generateContent'));
  app.post('/v1internal::streamGenerateContent', (request, reply) => handleGenerateContent(request, reply, 'streamGenerateContent'));
  app.post('/v1internal::countTokens', (request, reply) => handleGenerateContent(request, reply, 'countTokens'));
}
