import { serializeProxyRequest, type ProxyPost } from '../originalRequest.js';
import { Headers } from 'undici';
import { isHopByHopHeader, withoutConnectionHeaders } from '../../shared/headers.js';
import type { ProxySourceSnapshot } from '../../services/proxySourceSnapshot.js';
import { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import { asRecord } from '../../shared/values.js';
import { errorMessage as getErrorMessage } from '../../shared/errors.js';
import { getCurrentRequestLifecycle, requestCanRetry, throwIfRequestTerminated } from '../logicalRequestLifecycle.js';
import type { FastifyRequest } from 'fastify';
import { recordDownstreamCostUsage } from '../../services/downstreamPolicyService.js';
import {
  resolveAttemptBilling,
  resolveSurfaceUsage,
  runProxyBestEffort,
  writeNoChannelProxyLog,
  writeSurfaceProxyLog,
  ZERO_PROXY_TOKENS,
  type AttemptBillingInput,
  type NoChannelProxyLog,
  type SurfaceProxyLog,
  type UsageResponseContext,
} from '../proxyAccounting.js';

export { writeNoChannelProxyLog, type NoChannelProxyLog };
import { resolveChannelProxyUrl, withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import type { SiteProxyConfigLike } from '../../services/siteProxy.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import type { DownstreamRoutingPolicy } from '../../services/downstreamPolicyTypes.js';
import { reportProxyAllFailed, reportTokenExpired } from '../../services/alertService.js';
import { isTokenExpiredError } from '../../services/alertRules.js';
import { shouldRetryProxyRequest } from '../../services/proxyRetryPolicy.js';
import { resolveProxyLogBilling } from '../../services/proxyBilling.js';
import type { DownstreamClientContext } from '../downstreamClientContext.js';
import { dispatchRuntimeRequest } from '../executors/runtimeExecutor.js';
import type { BuiltEndpointRequest, EndpointFlowFailure } from '../orchestration/endpointFlow.js';
import { buildUpstreamUrl } from '../orchestration/upstreamRequest.js';
import { recordOauthQuotaHeadersSnapshot, recordOauthQuotaResetHint } from '../../services/oauth/quota.js';
import { refreshOauthAccessTokenSingleflight } from '../../services/oauth/refreshSingleflight.js';
import { proxyChannelCoordinator } from '../../services/proxyChannelCoordinator.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { hideCredentialEchoes } from '../../services/credentialDisplayText.js';
import { readRuntimeResponseText, type RuntimeResponse } from '../executors/types.js';
import { selectProxyChannelForAttempt } from '../channelSelection.js';

type SelectedChannel = Awaited<ReturnType<typeof tokenRouter.selectChannel>>;
type SurfaceWarningScope = 'chat' | 'responses' | 'rerank';

type SurfaceSelectedChannel = {
  sourceSnapshot?: ProxySourceSnapshot;
  channel: { routeId: number | null; id: number };
  account: { id: number; username?: string | null; identityRevision?: number };
  site: { name?: string | null };
  actualModel?: string | null;
};

export function finalizeRetryAsUpstreamFailure(status: number, message: string) {
  return { action: 'respond', status, payload: { error: { message, type: 'upstream_error' } } } as const;
}

export function finalizeRetryAsExecutionFailure(message: string) {
  return finalizeRetryAsUpstreamFailure(502, `Upstream error: ${message}`);
}

type SurfaceFailureOutcome = { action: 'retry' } | ReturnType<typeof finalizeRetryAsUpstreamFailure>;

type SurfaceOauthRefreshSelectedChannel = {
  sourceSnapshot?: ProxySourceSnapshot;
  account: {
    id: number;
    identityRevision?: number;
    accessToken?: string | null;
    extraConfig?: string | null;
  };
  tokenValue: string;
};

type SurfaceOauthRefreshContext<TRequest extends BuiltEndpointRequest> = {
  request: TRequest;
  response: Awaited<ReturnType<typeof dispatchRuntimeRequest>>;
  rawErrText: string;
};

type SurfaceSuccessSelectedChannel = SurfaceSelectedChannel & {
  account: Record<string, unknown> & {
    id: number;
    username?: string | null;
    accessToken?: string | null;
    apiToken?: string | null;
    extraConfig: string | null;
    platformUserId?: number | null;
  };
  site: Record<string, unknown> & {
    id: number;
    url: string;
    platform: string;
    apiKey?: string | null;
    useSystemProxy?: boolean | null;
    proxyUrl?: string | null;
    name?: string | null;
  };
  tokenValue: string;
  tokenName?: string | null;
};

type SurfaceResolvedUsageSummary = Awaited<ReturnType<typeof resolveSurfaceUsage>>;

// 规则、原文转发和兼容重试都可能改变请求体，只读取成功派发的版本。
export function getExpectedChatChoices({ body }: BuiltEndpointRequest): number {
  const { n } = body;
  return typeof n === 'number' && Number.isSafeInteger(n) && n > 0 ? n : 1;
}

export async function selectSurfaceChannelForAttempt(input: {
  requestedModel: string;
  downstreamPolicy: DownstreamRoutingPolicy;
  excludeChannelIds: number[];
  retryCount: number;
  stickySessionKey?: string | null;
  forcedChannelId?: number | null;
}): Promise<SelectedChannel> {
  return await selectProxyChannelForAttempt(input);
}

export function buildSurfaceStickySessionKey(input: {
  clientContext?: DownstreamClientContext | null;
  requestedModel: string;
  downstreamPath: string;
  downstreamApiKeyId?: number | null;
}): string | null {
  return proxyChannelCoordinator.buildStickySessionKey({
    clientKind: input.clientContext?.clientKind || null,
    sessionId: input.clientContext?.sessionId || null,
    requestedModel: input.requestedModel,
    downstreamPath: input.downstreamPath,
    downstreamApiKeyId: input.downstreamApiKeyId,
  });
}

export function getSurfaceStickyPreferredChannelId(stickySessionKey?: string | null): number | null {
  if (!stickySessionKey) return null;
  return proxyChannelCoordinator.getStickyChannelId(stickySessionKey);
}

export function bindSurfaceStickyChannel(input: {
  stickySessionKey?: string | null;
  selected: {
    channel: { id: number };
    account?: { extraConfig?: string | null; oauthProvider?: string | null } | null;
  };
}): void {
  proxyChannelCoordinator.bindStickyChannel(
    input.stickySessionKey,
    input.selected.channel.id,
  );
}

export function clearSurfaceStickyChannel(input: {
  stickySessionKey?: string | null;
  selected: {
    channel: { id: number };
  };
}): void {
  proxyChannelCoordinator.clearStickyChannel(
    input.stickySessionKey,
    input.selected.channel.id,
  );
}

export async function acquireSurfaceChannelLease(input: {
  stickySessionKey?: string | null;
  selected: {
    channel: { id: number };
    site: { id: number; maxConcurrency?: number | null };
    account?: { extraConfig?: string | null; oauthProvider?: string | null } | null;
  };
}) {
  const channelLeaseResult = await proxyChannelCoordinator.acquireChannelLease({
    // Only session-addressable requests should consume the guarded per-channel
    // lease pool. Requests without a stable downstream session key should keep
    // the pre-sticky-session parallel behavior instead of contending globally.
    channelId: input.stickySessionKey ? input.selected.channel.id : 0,
    accountExtraConfig: input.selected.account?.extraConfig,
    accountOauthProvider: input.selected.account?.oauthProvider,
  });
  if (channelLeaseResult.status === 'timeout') {
    return { ...channelLeaseResult, scope: 'channel' as const };
  }

  return channelLeaseResult;
}

export function buildSurfaceChannelBusyMessage(waitMs: number): string {
  return waitMs > 0
    ? `Channel busy: waited ${waitMs}ms for an available session slot`
    : 'Channel busy: no session slot available';
}

export function buildSurfaceConcurrencyBusyMessage(scope: 'channel' | 'site', waitMs: number): string {
  if (scope === 'site') {
    return waitMs > 0
      ? `Site busy: waited ${waitMs}ms for an available concurrency slot`
      : 'Site busy: no concurrency slot available';
  }
  return buildSurfaceChannelBusyMessage(waitMs);
}

type SurfaceSiteRequest = Parameters<typeof runWithSiteApiEndpointPool>[0];

/** 统一处理站点 API 地址池和站点并发租约，供各协议 surface 复用。 */
export async function runWithSurfaceSiteConcurrency<T>(
  site: SurfaceSiteRequest,
  operation: (siteBaseUrl: string) => Promise<T>,
  requiredBaseUrl?: string,
): Promise<T> {
  // 即使站点不限制并发，也要经过地址池；这里的 0 只表示不限制租约数量。
  return runWithSiteApiEndpointPool(site, (target) => operation(target.baseUrl), requiredBaseUrl);
}

export class SurfaceEndpointError extends SiteApiEndpointRequestError {
  readonly aggregateFailure: EndpointFlowFailure['aggregateFailure'];

  constructor(result: EndpointFlowFailure) {
    super(result.errText || 'unknown error', {
      status: result.status || 502,
      rawErrText: result.rawErrText || result.errText || 'unknown error',
      attemptTimedOut: result.attemptTimedOut,
      addressIndependent: !!result.aggregateFailure,
    });
    this.aggregateFailure = result.aggregateFailure;
  }
}

export function getSurfaceRequestFailure(error: unknown) {
  const details = asRecord(error);
  const endpoint = error instanceof SiteApiEndpointRequestError || details?.name === 'SiteApiEndpointRequestError';
  const status = typeof details?.status === 'number' ? details.status : null;
  const rawErrText = typeof details?.rawErrText === 'string' ? details.rawErrText : null;
  return {
    status: endpoint && status !== null ? status : 502,
    message: rawErrText?.trim() ? rawErrText : (error instanceof Error ? error.message : 'Upstream request failed'),
    isSiteConcurrencyBusy: details?.siteConcurrencyTimeout === true,
    attemptTimedOut: endpoint && details?.attemptTimedOut === true,
    // 对话入口还接收带 HTTP 状态的上游错误。保留状态缺失与明确返回 502 的区别。
    upstream: endpoint || (status !== null && status >= 500) ? { status, rawErrText } : null,
  };
}

export function buildSurfacePostInit(
  site: SiteProxyConfigLike,
  request: ProxyPost,
  channelProxyUrl?: string | null,
) {
  const init = withSiteRecordProxyRequestInit(site, {
    method: 'POST', headers: request.headers, body: serializeProxyRequest(request),
  }, channelProxyUrl);
  if (site.customHeaders && (request.requestBody === 'original' || request.requestBody === 'model')) {
    // 合并自定义头后，正文的编码、长度和连接信息仍由发送层决定。
    const headers = withoutConnectionHeaders(Object.fromEntries(new Headers(init.headers).entries()));
    for (const name of Object.keys(headers)) {
      if (isHopByHopHeader(name) || name === 'content-length' || name === 'content-encoding') delete headers[name];
    }
    init.headers = headers;
  }
  return init;
}

export function createSurfaceDispatchRequest(input: {
  dispatchTrace?: ProxyDispatchTrace;
  site: SiteProxyConfigLike & { url: string };
  accountExtraConfig?: string | null;
  siteUrl?: string;
}) {
  const channelProxyUrl = resolveChannelProxyUrl(input.site, input.accountExtraConfig);
  return (
    request: BuiltEndpointRequest,
    targetUrl?: string,
    signal?: AbortSignal,
  ) => (
    dispatchRuntimeRequest({
      dispatchTrace: input.dispatchTrace,
      siteUrl: input.siteUrl ?? input.site.url,
      targetUrl,
      signal,
      request,
      buildInit: (_requestUrl, requestForFetch) => buildSurfacePostInit(input.site, requestForFetch, channelProxyUrl),
    })
  );
}

export async function trySurfaceOauthRefreshRecovery<TRequest extends BuiltEndpointRequest>(input: {
  ctx: SurfaceOauthRefreshContext<TRequest>;
  selected: SurfaceOauthRefreshSelectedChannel;
  siteUrl: string;
  buildRequest: (endpoint: TRequest['endpoint']) => TRequest;
  dispatchRequest: (
    request: TRequest,
    targetUrl: string,
  ) => Promise<Awaited<ReturnType<typeof dispatchRuntimeRequest>>>;
  captureFailureBody?: boolean;
}): Promise<{
  upstream: Awaited<ReturnType<typeof dispatchRuntimeRequest>>;
  upstreamPath: string;
  request?: TRequest;
  targetUrl?: string;
} | null> {
  try {
    throwIfRequestTerminated();
    const revision = input.selected.sourceSnapshot?.accountIdentityRevision ?? input.selected.account.identityRevision;
    const refreshed = await refreshOauthAccessTokenSingleflight(input.selected.account.id, revision);
    throwIfRequestTerminated();
    if (revision !== undefined && refreshed.identityRevision !== revision) return null;
    input.selected.tokenValue = refreshed.accessToken;
    input.selected.account = {
      ...input.selected.account,
      accessToken: refreshed.accessToken,
      extraConfig: refreshed.extraConfig,
    };

    const refreshedRequest = input.buildRequest(input.ctx.request.endpoint);
    const refreshedTargetUrl = buildUpstreamUrl(input.siteUrl, refreshedRequest.path);
    const refreshedResponse = await input.dispatchRequest({ ...refreshedRequest, retryReason: 'oauth_refresh' }, refreshedTargetUrl);
    if (input.ctx.response !== refreshedResponse && !input.ctx.response.bodyUsed) {
      await input.ctx.response.body?.cancel().catch(() => undefined);
    }
    if (refreshedResponse.ok) {
      return {
        upstream: refreshedResponse,
        upstreamPath: refreshedRequest.path,
        request: refreshedRequest,
        targetUrl: refreshedTargetUrl,
      };
    }

    input.ctx.request = refreshedRequest;
    input.ctx.response = refreshedResponse;
    if (input.captureFailureBody !== false) {
      const failureBody = await readRuntimeResponseText(refreshedResponse).catch(() => '');
      input.ctx.rawErrText = failureBody.trim() || 'unknown error';
    }
  } catch (error) {
    throwIfRequestTerminated();
    console.warn('[proxy/shared] OAuth refresh recovery failed', error);
  }

  return null;
}

export function handleSurfaceStreamReadError(error: unknown, headersSent: boolean) {
  if (!headersSent && requestCanRetry()) throw error;
  return { status: 'failed' as const, errorMessage: getErrorMessage(error, 'upstream stream interrupted') };
}

// 在地址池、通道、告警和下游看到错误正文之前去掉上游回显的凭据。
export async function readDirectError(upstream: RuntimeResponse, tokenValue: string) {
  const text = await readRuntimeResponseText(upstream, { strict: true })
    .catch(() => `Unable to read upstream error (HTTP ${upstream.status})`);
  return hideCredentialEchoes(tokenValue)(text);
}

export type DirectAttempt = {
  selected: NonNullable<SelectedChannel>;
  requestedModel: string;
  modelName: string;
  request: FastifyRequest;
  requestStartedAtMs: number;
  retryCount: number;
  surface: AttemptBillingInput['surface'];
  downstreamResponse?: SurfaceProxyLog['downstreamResponse'];
  dispatchTrace: ProxyDispatchTrace;
  downstreamPath: string;
  clientContext: DownstreamClientContext;
  downstreamApiKeyId: number | null;
  isStream: boolean;
};

type AttemptLogEntry = Pick<SurfaceProxyLog,
  'status' | 'httpStatus' | 'latencyMs' | 'firstByteLatencyMs' | 'attemptTimedOut' | 'errorMessage'
  | 'promptTokens' | 'completionTokens' | 'totalTokens' | 'estimatedCost' | 'billingDetails' | 'usageSource'
>;

function writeAttemptLog(attempt: DirectAttempt, entry: AttemptLogEntry) {
  // 这些接口在发起日志写入后即可响应；Gemini 单独等待日志落库。
  void writeSurfaceProxyLog({
    warningScope: attempt.surface,
    dispatchTrace: attempt.dispatchTrace,
    downstreamResponse: attempt.downstreamResponse,
    selected: attempt.selected,
    modelRequested: attempt.requestedModel,
    modelActual: attempt.modelName,
    downstreamPath: attempt.downstreamPath,
    clientContext: attempt.clientContext,
    downstreamApiKeyId: attempt.downstreamApiKeyId,
    isStream: attempt.isStream,
    retryCount: attempt.retryCount,
    ...ZERO_PROXY_TOKENS,
    ...entry,
  });
}

/** 上游返回失败或流中断后，仍须结算已实际收到的用量；没有用量的失败只记尝试日志。 */
export async function recordMeteredSurfaceOutcome(input: Omit<SurfaceProxyLog, 'status' | 'errorMessage'> & UsageResponseContext & {
  selected: SurfaceSuccessSelectedChannel;
  modelActual: string;
  requestStartedAtMs: number;
  recordDownstreamCost: (cost: number) => void | Promise<void>;
  failure?: string;
}) {
  if (input.failure !== undefined && !input.upstreamUsagePresent) {
    await writeSurfaceProxyLog({ ...input, status: 'failed', errorMessage: input.failure, usageSource: 'unknown' });
    return;
  }
  await recordSurfaceSuccess({
    ...input,
    requestedModel: input.modelRequested,
    modelName: input.modelActual,
    outcome: { status: input.failure === undefined ? 'success' : 'failed', httpStatus: input.httpStatus, errorMessage: input.failure ?? null },
    logSuccess: (entry) => writeSurfaceProxyLog({ ...input, ...entry }),
    bestEffortMetrics: { warningScope: input.warningScope, errorLabel: `[proxy/${input.warningScope}] failed to resolve billing` },
  });
}

export async function recordProxyAttemptSuccess(input: DirectAttempt & AttemptBillingInput & {
  httpStatus: number;
  latencyMs: number;
  firstByteLatencyMs?: number | null;
}) {
  const billing = await resolveAttemptBilling(input);
  const { surface, selected, latencyMs, modelName, request } = input;
  await runProxyBestEffort(surface, 'record channel success', () =>
    tokenRouter.recordSuccess(selected.channel.id, latencyMs, billing.estimatedCost, modelName, selected.account.id, selected.sourceSnapshot));

  if (surface === 'images') {
    await runProxyBestEffort(surface, 'record downstream cost usage', () => recordDownstreamCostUsage(request, billing.estimatedCost));
  } else {
    recordDownstreamCostUsage(request, billing.estimatedCost);
  }
  if (input.surface !== 'videos') {
    writeAttemptLog(input, {
      status: 'success',
      httpStatus: input.httpStatus,
      latencyMs,
      firstByteLatencyMs: input.firstByteLatencyMs,
      errorMessage: null,
      ...billing,
    });
  }
}

export async function recordProxyAttemptFailure(input: DirectAttempt & {
  httpStatus: number;
  errorText: string;
  firstByteLatencyMs?: number | null;
  latencyMs?: number;
  stream?: UsageResponseContext;
  malformedResponse?: boolean;
  attemptTimedOut?: boolean;
}) {
  const { surface, selected, httpStatus, errorText, modelName } = input;
  const label = input.malformedResponse ? 'record malformed upstream response' : 'record channel failure';
  await runProxyBestEffort(surface, label, () => tokenRouter.recordFailure(selected.channel.id, {
    status: input.stream ? 502 : httpStatus, errorText, modelName,
  }, selected.account.id, selected.sourceSnapshot));
  if (input.surface === 'completions' && input.stream) {
    await recordMeteredSurfaceOutcome({
      ...input, ...input.stream,
      warningScope: surface, modelRequested: input.requestedModel, modelActual: modelName,
      latencyMs: input.latencyMs ?? Date.now() - input.requestStartedAtMs, failure: errorText,
      recordDownstreamCost: (cost) => recordDownstreamCostUsage(input.request, cost),
    });
    return;
  }
  if (input.surface !== 'videos') {
    writeAttemptLog(input, {
      status: 'failed',
      httpStatus,
      errorMessage: errorText,
      estimatedCost: 0,
      attemptTimedOut: input.attemptTimedOut,
      firstByteLatencyMs: input.firstByteLatencyMs,
      latencyMs: input.latencyMs ?? Date.now() - input.requestStartedAtMs,
      ...(surface === 'completions' || surface === 'embeddings' ? { billingDetails: null } : {}),
    });
  }
}

type SurfaceLogEntry = Omit<SurfaceProxyLog,
  'warningScope' | 'selected' | 'modelActual' | 'clientContext' | 'downstreamApiKeyId' | 'downstreamPath'
> & { selected: SurfaceSelectedChannel };

export async function recordSurfaceSuccess(input: UsageResponseContext & {
  selected: SurfaceSuccessSelectedChannel;
  requestedModel: string;
  modelName: string;
  requestStartedAtMs: number;
  isStream?: boolean | null;
  firstByteLatencyMs?: number | null;
  attemptTimedOut?: boolean;
  latencyMs: number;
  retryCount: number;
  upstreamPath?: string | null;
  unconfirmedStream?: string;
  outcome?: { status: 'success' | 'failed' | 'retried'; httpStatus: number; errorMessage: string | null };
  logSuccess: (args: SurfaceLogEntry) => Promise<void>;
  recordDownstreamCost?: (estimatedCost: number) => void | Promise<void>;
  bestEffortMetrics?: {
    errorLabel: string;
    warningScope?: string;
  };
}): Promise<{
  resolvedUsage: SurfaceResolvedUsageSummary;
  estimatedCost: number;
  billingDetails: unknown;
}> {
  let resolvedUsage: SurfaceResolvedUsageSummary = {
    promptTokens: input.parsedUsage.promptTokens,
    completionTokens: input.parsedUsage.completionTokens,
    totalTokens: input.parsedUsage.totalTokens,
    recoveredFromSelfLog: false,
    estimatedCostFromQuota: 0,
    selfLogBillingMeta: null,
    usageSource: input.upstreamUsagePresent ? 'upstream' : 'unknown',
  };
  let estimatedCost = 0;
  let billingResolved = false;
  let billingDetails: unknown = null;

  try {
    resolvedUsage = await resolveSurfaceUsage(input);
    const billing = await resolveProxyLogBilling({
      site: input.selected.site,
      account: input.selected.account,
      tokenValue: input.selected.tokenValue,
      modelName: input.modelName,
      parsedUsage: input.parsedUsage,
      resolvedUsage,
    });
    estimatedCost = billing.estimatedCost;
    billingResolved = true;
    billingDetails = billing.billingDetails;
  } catch (error) {
    if (!input.bestEffortMetrics) {
      throw error;
    }
    console.error(input.bestEffortMetrics.errorLabel, error);
  }

  if (!input.unconfirmedStream && (!input.outcome || input.outcome.status === 'success') && !getCurrentRequestLifecycle()?.signal.aborted) {
    await runProxyBestEffort(input.bestEffortMetrics?.warningScope ?? 'shared', 'record channel success', () =>
      tokenRouter.recordSuccess(input.selected.channel.id, input.latencyMs, estimatedCost, input.modelName,
        input.selected.account.id, input.selected.sourceSnapshot));
  }
  if (input.bestEffortMetrics && input.recordDownstreamCost) {
    await runProxyBestEffort(input.bestEffortMetrics.warningScope ?? 'shared', 'record downstream cost usage',
      () => input.recordDownstreamCost?.(estimatedCost));
  } else {
    await input.recordDownstreamCost?.(estimatedCost);
  }
  const logTokens = resolvedUsage.usageSource === 'unknown'
    ? {
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    }
    : {
      promptTokens: resolvedUsage.promptTokens,
      completionTokens: resolvedUsage.completionTokens,
      totalTokens: resolvedUsage.totalTokens,
    };
  await input.logSuccess({
    selected: input.selected,
    modelRequested: input.requestedModel,
    status: input.outcome?.status ?? 'success',
    httpStatus: input.outcome?.httpStatus ?? 200,
    isStream: input.isStream ?? null,
    firstByteLatencyMs: input.firstByteLatencyMs ?? null,
    latencyMs: input.latencyMs,
    errorMessage: input.outcome?.errorMessage ?? null,
    unconfirmedStream: input.unconfirmedStream,
    retryCount: input.retryCount,
    promptTokens: logTokens.promptTokens,
    completionTokens: logTokens.completionTokens,
    totalTokens: logTokens.totalTokens,
    usageSource: resolvedUsage.usageSource,
    estimatedCost: billingResolved ? estimatedCost : undefined,
    billingDetails,
    upstreamPath: input.upstreamPath,
    attemptTimedOut: input.attemptTimedOut,
  });

  if (input.upstreamHeaders && (!input.selected.sourceSnapshot || input.selected.sourceSnapshot.credentialType === 'oauth')) {
    void recordOauthQuotaHeadersSnapshot({
      accountId: input.selected.account.id,
      expectedIdentityRevision: input.selected.sourceSnapshot?.accountIdentityRevision ?? input.selected.account.identityRevision,
      headers: input.upstreamHeaders,
    }).catch((error) => {
      console.warn('[proxy/shared] failed to record oauth quota headers', error);
    });
  }

  return {
    resolvedUsage,
    estimatedCost,
    billingDetails,
  };
}

export function createSurfaceFailureToolkit(input: {
  downstreamResponse?: SurfaceProxyLog['downstreamResponse'];
  warningScope: SurfaceWarningScope;
  downstreamPath: string;
  maxRetries: number;
  clientContext?: DownstreamClientContext | null;
  downstreamApiKeyId?: number | null;
}) {
  const dispatchTrace = getCurrentRequestLifecycle()?.websocketTrace ?? new ProxyDispatchTrace();
  const logContext = {
    dispatchTrace,
    downstreamResponse: input.downstreamResponse,
    warningScope: input.warningScope,
    downstreamPath: input.downstreamPath,
    clientContext: input.clientContext,
    downstreamApiKeyId: input.downstreamApiKeyId ?? null,
  };
  const log = (args: SurfaceLogEntry) => writeSurfaceProxyLog({
    ...args,
    ...logContext,
    modelActual: args.selected.actualModel ?? null,
    billingDetails: args.billingDetails ?? null,
  });

  const maybeRetry = (retryCount: number) => requestCanRetry() && retryCount < input.maxRetries
    ? { action: 'retry' as const }
    : null;

  const runBestEffort = (label: string, fn: () => Promise<unknown>) => {
    void Promise.resolve().then(() => runProxyBestEffort(input.warningScope, label, fn));
  };

  return {
    log,
    dispatchTrace,
    async handleUpstreamFailure(args: {
      requestedModel: string;
      modelName: string;
      status: number;
      errText: string;
      rawErrText?: string | null;
      isStream?: boolean | null;
      firstByteLatencyMs?: number | null;
      attemptTimedOut?: boolean;
      latencyMs: number;
      retryCount: number;
    } & (
      | { selected: SurfaceSelectedChannel; aggregateFailure?: never }
      | {
        selected: SurfaceSuccessSelectedChannel;
        aggregateFailure: EndpointFlowFailure['aggregateFailure'];
        requestStartedAtMs: number;
        request: FastifyRequest;
      }
    )): Promise<SurfaceFailureOutcome> {
      const rawErrText = args.rawErrText || args.errText;
      // 聚合时上游已返回成功响应头，本地首字节超时仍可换通道，但不扣通道健康分。
      if (!(args.attemptTimedOut && args.aggregateFailure)) {
        await tokenRouter.recordFailure(args.selected.channel.id, {
          status: args.status,
          errorText: rawErrText,
          modelName: args.modelName,
        }, args.selected.account.id, args.selected.sourceSnapshot);
      }
      const entry = {
        modelRequested: args.requestedModel,
        httpStatus: args.status,
        isStream: args.isStream ?? null,
        firstByteLatencyMs: args.firstByteLatencyMs ?? null,
        attemptTimedOut: args.attemptTimedOut,
        latencyMs: args.latencyMs,
        retryCount: args.retryCount,
        upstreamPath: args.aggregateFailure?.upstreamPath,
      };
      if (args.aggregateFailure?.upstreamUsagePresent) {
        await recordMeteredSurfaceOutcome({
          ...logContext, ...entry, ...args.aggregateFailure,
          selected: args.selected, modelActual: args.modelName, failure: args.errText,
          requestStartedAtMs: args.requestStartedAtMs,
          recordDownstreamCost: (cost) => recordDownstreamCostUsage(args.request, cost),
        });
      } else {
        await log({ ...entry, selected: args.selected, status: 'failed', errorMessage: args.errText });
      }
      runBestEffort('record oauth quota reset hint', () => recordOauthQuotaResetHint({
        accountId: args.selected.account.id,
        expectedIdentityRevision: args.selected.sourceSnapshot?.accountIdentityRevision ?? args.selected.account.identityRevision,
        statusCode: args.status,
        errorText: rawErrText,
      }));

      if (isTokenExpiredError({ status: args.status, message: args.errText })) {
        runBestEffort('report token expired', () => reportTokenExpired({
          accountId: args.selected.account.id,
          expectedIdentityRevision: args.selected.sourceSnapshot?.accountIdentityRevision ?? args.selected.account.identityRevision,
          username: args.selected.account.username,
          siteName: args.selected.site.name,
          detail: `HTTP ${args.status}`,
        }));
      }

      if (shouldRetryProxyRequest(args.status, args.errText)) {
        const retry = maybeRetry(args.retryCount);
        if (retry) return retry;
      }

      runBestEffort('report proxy all failed', () => reportProxyAllFailed({
        model: args.requestedModel,
        reason: `upstream returned HTTP ${args.status}`,
      }));

      return finalizeRetryAsUpstreamFailure(args.status, args.errText);
    },

    async handleDetectedFailure(args: UsageResponseContext & {
      selected: SurfaceSuccessSelectedChannel;
      requestedModel: string;
      modelName: string;
      failure: { status: number; reason: string };
      isStream?: boolean | null;
      firstByteLatencyMs?: number | null;
      attemptTimedOut?: boolean;
      latencyMs: number;
      retryCount: number;
      requestStartedAtMs: number;
      recordDownstreamCost: (cost: number) => void | Promise<void>;
      upstreamPath?: string | null;
    }): Promise<SurfaceFailureOutcome> {
      await runProxyBestEffort(input.warningScope, 'record channel failure', () =>
        tokenRouter.recordFailure(args.selected.channel.id, {
          status: args.failure.status,
          errorText: args.failure.reason,
          modelName: args.modelName,
        }, args.selected.account.id, args.selected.sourceSnapshot));
      await recordMeteredSurfaceOutcome({
        ...args,
        ...logContext,
        modelRequested: args.requestedModel,
        modelActual: args.modelName,
        httpStatus: args.failure.status,
        failure: args.failure.reason,
      });

      if (shouldRetryProxyRequest(args.failure.status, args.failure.reason)) {
        const retry = maybeRetry(args.retryCount);
        if (retry) return retry;
      }

      runBestEffort('report proxy all failed', () => reportProxyAllFailed({
        model: args.requestedModel,
        reason: args.failure.reason,
      }));

      return finalizeRetryAsUpstreamFailure(args.failure.status, args.failure.reason);
    },

    async handleExecutionError(args: {
      selected: SurfaceSelectedChannel;
      requestedModel: string;
      modelName: string;
      errorMessage: string;
      isStream?: boolean | null;
      firstByteLatencyMs?: number | null;
      attemptTimedOut?: boolean;
      latencyMs: number;
      retryCount: number;
    }): Promise<SurfaceFailureOutcome> {
      await tokenRouter.recordFailure(args.selected.channel.id, {
        errorText: args.errorMessage,
        modelName: args.modelName,
      }, args.selected.account.id, args.selected.sourceSnapshot);
      await log({
        selected: args.selected,
        modelRequested: args.requestedModel,
        status: 'failed',
        httpStatus: 0,
        isStream: args.isStream ?? null,
        firstByteLatencyMs: args.firstByteLatencyMs ?? null,
        attemptTimedOut: args.attemptTimedOut,
        latencyMs: args.latencyMs,
        errorMessage: args.errorMessage,
        retryCount: args.retryCount,
      });

      const retry = maybeRetry(args.retryCount);
      if (retry) return retry;

      runBestEffort('report proxy all failed', () => reportProxyAllFailed({
        model: args.requestedModel,
        reason: args.errorMessage || 'network failure',
      }));

      return finalizeRetryAsExecutionFailure(args.errorMessage || 'network failure');
    },

    async recordStreamFailure(args: UsageResponseContext & {
      selected: SurfaceSuccessSelectedChannel;
      requestedModel: string;
      modelName: string;
      errorMessage: string | null;
      latencyMs: number;
      retryCount: number;
      runtimeFailureStatus?: number;
      affectsChannelHealth?: boolean;
      isStream?: boolean;
      httpStatus?: number;
      requestStartedAtMs: number;
      upstreamPath: string;
      firstByteLatencyMs: number | null;
      recordDownstreamCost: (cost: number) => void;
    }) {
      const failure = args.errorMessage || 'stream processing failed';
      if (args.affectsChannelHealth !== false) {
        await runProxyBestEffort(input.warningScope, 'record channel failure', () =>
          tokenRouter.recordFailure(args.selected.channel.id, {
            ...(args.runtimeFailureStatus !== undefined ? { status: args.runtimeFailureStatus } : {}),
            errorText: failure, modelName: args.modelName,
          }, args.selected.account.id, args.selected.sourceSnapshot));
      }
      await recordMeteredSurfaceOutcome({
        ...args,
        ...logContext,
        modelRequested: args.requestedModel,
        modelActual: args.modelName,
        failure,
        isStream: args.isStream ?? true,
        httpStatus: args.httpStatus ?? 200,
      });
    },
  };
}
