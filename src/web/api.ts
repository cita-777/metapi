import { createTRPCClient, httpLink, isTRPCClientError, type TRPCClient } from '@trpc/client';
import type { AppRouter } from '../server/trpc/router.js';
import { routeDefaultsSchema } from '../shared/routeDefaults.js';
import type { ProxyProtocolLog } from '../shared/proxyLogMeta.js';
import { probeMessage, readProbeResult, siteProbeStream } from './domain/siteProbe.js';
import { parseSseBlock } from './domain/sse.js';
import { ZOD_RESPONSE_ERROR_MESSAGE } from './domain/errorMessage.js';
import { isRecord } from './valueHelpers.js';
import {
  type SiteProbeDetail, keySummarySchema,
  runtimeSettingsSchema, checkinQuerySchema, eventsQuerySchema, announcementsQuerySchema,
  announcementItemSchema, webdavSchema, parseContract, type RecordQuery,
} from './domain/operationsContracts';
import type { InsightLog, InsightLogQuery, InsightLogsResponse, DashboardInsightResponse } from '../shared/routingInsights';
export type { InsightLog, InsightLogQuery, InsightLogsResponse, DashboardInsightResponse } from '../shared/routingInsights';
import type { ProtocolRoutingMode, RouteDecision } from '../shared/tokenRouteContract';
import type { RouteSummary, ManagedRoute, ManagedRouteChannel, RouteWritePayload, RouteDraftPreview } from '../shared/routingManagement';
export type { RouteSummary, RoutingStrategy, RoutingPreset, RoutingWeights, RouteRoutingConfig, ManagedRoute, ManagedRouteChannel, RouteWritePayload, RouteDraftPreview } from '../shared/routingManagement';
import type { ModelsMarketplaceResponse } from '../shared/modelsMarketplace';
export type { ModelsMarketplaceResponse, MarketplaceModel, MarketplaceAccount, ModelPricingSource } from '../shared/modelsMarketplace';
import type { OpenRouterKeyAction, OpenRouterKeyResult, OpenRouterKeyScope, ManagementSite, ManagementAccountsResponse, ManagementToken, ManagementDownstreamKey } from '../shared/managementResources.js';
import type { CheckinDetection } from '../shared/checkinDetection.js';
import { getAuthSession, isCurrentAuthSession, persistAuthSession, type AuthSession } from './authSession.js';
import { ApiError, fetchApiResponse, responseError, withApiResponse, type ApiRequestOptions, type RequestOptions } from './apiTransport.js';
export { ApiError } from './apiTransport.js';
export type { ApiRequestOptions } from './apiTransport.js';

type BufferLike = {
  from(data: ArrayBuffer): { toString(encoding: "base64"): string };
};

const nodeBuffer = (globalThis as typeof globalThis & { Buffer?: BufferLike })
  .Buffer;

function parseContentDispositionFilename(
  headerValue: string | null,
): string | null {
  if (!headerValue) return null;
  const utf8Match = /filename\*=UTF-8''([^;]+)/i.exec(headerValue);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1]);
    } catch {
      return utf8Match[1];
    }
  }
  const quotedMatch = /filename="([^"]+)"/i.exec(headerValue);
  if (quotedMatch?.[1]) return quotedMatch[1];
  const bareMatch = /filename=([^;]+)/i.exec(headerValue);
  return bareMatch?.[1]?.trim() || null;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  if (nodeBuffer) {
    return nodeBuffer.from(buffer).toString("base64");
  }

  let binary = "";
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  for (let index = 0; index < bytes.length; index += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
  }
  return btoa(binary);
}

async function request<T = any>(
  url: string,
  options: RequestOptions = {},
): Promise<T> {
  return withApiResponse(url, options, async (res) => {
    if (!res.ok) {
      throw await responseError(res);
    }
    return res.json() as Promise<T>;
  });
}

async function requestRpc<T>(
  options: ApiRequestOptions,
  call: (client: TRPCClient<AppRouter>) => Promise<T>,
): Promise<T> {
  // httpLink 会先异步准备请求头，必须在这个间隙之前确定会话代次。
  const session = getAuthSession();
  const assertCurrent = () => {
    if (options.signal?.aborted || !isCurrentAuthSession(session)) {
      throw new DOMException('请求已取消', 'AbortError');
    }
  };
  const client = createTRPCClient<AppRouter>({
    links: [httpLink({
      url: '/api/trpc',
      fetch: (url, init) => {
        assertCurrent();
        return withApiResponse(String(url), { ...init, ...options }, async (response) => {
          if (!response.ok) throw await responseError(response);
          // 正文也要在会话和超时保护内读完。
          const data: unknown = await response.json();
          if (!isRecord(data) || !isRecord(data.result) || !Object.hasOwn(data.result, 'data')) {
            throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
          }
          return { ok: true, json: async () => data };
        });
      },
    })],
  });
  try {
    const result = await call(client);
    assertCurrent();
    return result;
  } catch (error) {
    const cause = isTRPCClientError(error) ? error.cause : error;
    // 认证拒绝会由 transport 主动结束原会话，仍须向调用方保留状态码。
    if (cause instanceof ApiError && (cause.status === 401 || cause.status === 403)) throw cause;
    assertCurrent();
    if (cause instanceof Error && !(cause instanceof SyntaxError)) throw cause;
    throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
  }
}

/** 创建账号或令牌时都只提交一次。断线时无法判断上游是否已创建模型 Key。 */
function createAccountResource(url: string, data: Record<string, unknown>, options: ApiRequestOptions) {
  const attempt = request(url, { ...options, method: 'POST', body: JSON.stringify(data) });
  if (!data?.creationId) return attempt;
  const uncertain = '可能已创建，请先到 OpenRouter 核对，勿重复提交';
  return attempt.then((receipt) => {
    if (!Number.isSafeInteger(receipt?.id)) throw new Error(uncertain);
    return receipt;
  }, (error: unknown) => {
    if (error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 408) throw error;
    throw new Error(uncertain);
  });
}

// 原始错误和响应体都可能带凭据，不能交给页面的“查看原文”。
function throwProbeError(error: unknown): never {
  if (error instanceof ApiError) throw new ApiError(error.status, probeMessage(error.message, error.status));
  if (error instanceof Error && (error.name === 'AbortError'
    || (error.name === 'TimeoutError' && /^请求超时（\d+s）$/.test(error.message)))) throw error;
  throw new Error(probeMessage());
}

async function readSse(
  response: Response,
  session: AuthSession,
  signal: AbortSignal | undefined,
  onEvent: (event: string, data: string) => void,
  incompleteFrameMessage?: string,
) {
  if (!response.ok) throw await responseError(response);
  if (!response.body) throw new Error("响应未返回流式内容");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const dispatch = (frame: string) => {
    if (!isCurrentAuthSession(session) || signal?.aborted) {
      throw new DOMException('请求已取消', 'AbortError');
    }
    const { event, data } = parseSseBlock(frame);
    if (data !== null) onEvent(event, data);
  };

  try {
    while (true) {
      const { done, value } = await reader.read();
      buffer = (buffer + decoder.decode(value, { stream: !done })).replace(/\r\n/g, "\n");
      const frames = buffer.split("\n\n");
      buffer = frames.pop() ?? "";
      for (const frame of frames) dispatch(frame);
      if (done) break;
    }
    if (buffer.trim()) {
      if (incompleteFrameMessage) throw new Error(incompleteFrameMessage);
      dispatch(buffer);
    }
  } finally {
    try { await reader.cancel(); } finally { reader.releaseLock(); }
  }
}

type UpdateCenterTaskStreamHandlers = {
  onLog?: (entry: { message?: string; seq?: number; createdAt?: string }) => void;
  onLogGap?: (gap: { firstLogSeq: number }) => void;
  onDone?: (payload: { status?: string }) => void;
  signal?: AbortSignal;
};

export class UpdateCenterLogOverflowError extends Error {
  override name = "UpdateCenterLogOverflowError";
}

async function streamSse(url: string, handlers: UpdateCenterTaskStreamHandlers) {
  const session = getAuthSession();
  const response = await fetchApiResponse(url, {
    method: "GET",
    signal: handlers.signal,
    headers: { Accept: "text/event-stream" },
    timeoutMs: 120_000,
  });
  await readSse(response, session, handlers.signal, (event, data) => {
    let payload: any = data.trim();
    try {
      payload = JSON.parse(payload);
    } catch {
      // 更新日志也可能直接发送文本。
    }
    if (event === "log") handlers.onLog?.(payload);
    else if (event === "log-gap") handlers.onLogGap?.(payload);
    else if (event === "done") handlers.onDone?.(payload);
    else if (event === "error" && payload?.code === "log_backpressure") {
      throw new UpdateCenterLogOverflowError("连接较慢，实时日志已中断");
    }
  });
}

function buildQueryString(
  params?: Record<string, string | number | boolean | null | undefined>,
) {
  if (!params) return "";
  const searchParams = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    searchParams.set(key, String(value));
  }
  const serialized = searchParams.toString();
  return serialized ? `?${serialized}` : "";
}

type TestChatRequestPayload = {
  model: string;
  messages: Array<{ role: string; content: string }>;
  targetFormat?: "openai" | "claude" | "responses" | "gemini";
  stream?: boolean;
  forcedChannelId?: number | null;
  temperature?: number;
  top_p?: number;
  max_tokens?: number;
  frequency_penalty?: number;
  presence_penalty?: number;
  seed?: number;
};

export type ProxyTestMethod = "POST" | "GET" | "DELETE";
export type ProxyTestRequestKind = "json" | "multipart" | "empty";

export type ProxyTestMultipartFile = {
  field: string;
  name: string;
  mimeType: string;
  dataUrl: string;
};

export type ProxyTestRequestEnvelope = {
  method: ProxyTestMethod;
  path: string;
  requestKind: ProxyTestRequestKind;
  stream?: boolean;
  jobMode?: boolean;
  rawMode?: boolean;
  forcedChannelId?: number | null;
  downstreamKeyId?: number;
  jsonBody?: unknown;
  rawJsonText?: string;
  multipartFields?: Record<string, string>;
  multipartFiles?: ProxyTestMultipartFile[];
};

const DEFAULT_PROXY_TEST_TIMEOUT_MS = 30_000;
const LONG_RUNNING_PROXY_TEST_TIMEOUT_MS = 150_000;

function resolveProxyTestTimeoutMs(data: ProxyTestRequestEnvelope) {
  if (data.jobMode) return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  if (data.path === "/v1/images/generations")
    return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  if (data.path === "/v1/images/edits")
    return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  if (data.path === "/v1/videos" && data.method === "POST")
    return LONG_RUNNING_PROXY_TEST_TIMEOUT_MS;
  return DEFAULT_PROXY_TEST_TIMEOUT_MS;
}

function proxyTestRequest(data: ProxyTestRequestEnvelope, options: ApiRequestOptions = {}) {
  return request("/api/test/proxy", {
    ...options,
    method: "POST",
    body: JSON.stringify(data),
    timeoutMs: options.timeoutMs ?? resolveProxyTestTimeoutMs(data),
  });
}

function proxyTestStreamRequest(
  data: ProxyTestRequestEnvelope,
  signal?: AbortSignal,
  timeoutMs = resolveProxyTestTimeoutMs(data),
) {
  return fetchApiResponse("/api/test/proxy/stream", {
    method: "POST",
    signal,
    body: JSON.stringify(data),
    timeoutMs,
  });
}

async function consumeProxyTestEvents(
  data: ProxyTestRequestEnvelope,
  options: { signal: AbortSignal; onEvent: (payload: unknown) => void },
) {
  const session = getAuthSession();
  const response = await proxyTestStreamRequest(data, options.signal, 0);
  await readSse(response, session, options.signal, (_event, text) => {
    if (text && text.trim() !== '[DONE]') options.onEvent(JSON.parse(text));
  });
}

export type ProxyTestJobResponse = {
  jobId: string;
  status: "pending" | "succeeded" | "failed" | "cancelled";
  result?: unknown;
  error?: unknown;
  createdAt?: string;
  updatedAt?: string;
  expiresAt?: string;
};

export type SystemProxyTestRequest = {
  proxyUrl?: string;
};

export type RuntimeRoutingWeightsPayload = {
  baseWeightFactor?: number;
  valueScoreFactor?: number;
  costWeight?: number;
  balanceWeight?: number;
  usageWeight?: number;
};

export type RuntimeSettingsPayload = {
  workspaceName?: string;
  checkinEnabled?: boolean;
  defaultRoutePreset?: 'balanced' | 'stable' | 'cost';
  proxyRequestTimeoutSec?: number;
  proxyMaxChannelAttempts?: number;
  proxyGlobalConcurrencyLimit?: number;
  notifyEnabled?: boolean;
  notifyErrors?: boolean;
  notifyBalance?: boolean;
  notifyBalanceThresholdUsd?: number;
  clearSecrets?: string[];
  proxyToken?: string;
  systemProxyUrl?: string;
  payloadRules?: Record<string, unknown> | null;
  modelAvailabilityProbeEnabled?: boolean;
  codexUpstreamWebsocketEnabled?: boolean;
  responsesCompactFallbackToResponsesEnabled?: boolean;
  protocolRoutingMode?: ProtocolRoutingMode;
  disableCrossProtocolFallback?: boolean;
  proxySessionChannelConcurrencyLimit?: number;
  proxySessionChannelQueueWaitMs?: number;
  proxyDebugTraceEnabled?: boolean;
  proxyDebugCaptureHeaders?: boolean;
  proxyDebugCaptureBodies?: boolean;
  proxyDebugCaptureStreamChunks?: boolean;
  proxyDebugTargetSessionId?: string;
  proxyDebugTargetClientKind?: string;
  proxyDebugTargetModel?: string;
  proxyDebugRetentionHours?: number;
  proxyDebugMaxBodyBytes?: number;
  checkinCron?: string;
  checkinScheduleMode?: "cron" | "interval";
  checkinIntervalHours?: number;
  balanceRefreshCron?: string;
  balanceCnyPerUsd?: number;
  logCleanupCron?: string;
  logCleanupUsageLogsEnabled?: boolean;
  logCleanupProgramLogsEnabled?: boolean;
  logCleanupRetentionDays?: number;
  webhookUrl?: string;
  barkUrl?: string;
  webhookEnabled?: boolean;
  barkEnabled?: boolean;
  serverChanEnabled?: boolean;
  serverChanKey?: string;
  telegramEnabled?: boolean;
  telegramApiBaseUrl?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
  telegramUseSystemProxy?: boolean;
  telegramMessageThreadId?: string;
  smtpEnabled?: boolean;
  smtpHost?: string;
  smtpPort?: number;
  smtpSecure?: boolean;
  smtpUser?: string;
  smtpPass?: string;
  smtpFrom?: string;
  smtpTo?: string;
  notifyCooldownSec?: number;
  adminIpAllowlist?: string[] | string;
  routingFallbackUnitCost?: number;
  proxyFirstByteTimeoutSec?: number;
  tokenRouterFailureCooldownMaxSec?: number;
  routingWeights?: RuntimeRoutingWeightsPayload;
  proxyErrorKeywords?: string[] | string;
  proxyEmptyContentFailEnabled?: boolean;
  globalBlockedBrands?: string[];
  globalAllowedModels?: string[];
};

export type UpdateCenterConfig = {
  enabled: boolean;
  channel: 'stable' | 'development';
  autoCheck: boolean;
};

export type UpdateCenterReleaseAsset = {
  name: string;
  downloadUrl: string;
  size: number | null;
  contentType: string | null;
};

export type UpdateCenterRelease = {
  channel?: 'stable' | 'development';
  prerelease?: boolean;
  source: 'github-release';
  rawVersion: string;
  normalizedVersion: string;
  tagName: string;
  displayVersion: string;
  url: string | null;
  publishedAt: string | null;
  assets: UpdateCenterReleaseAsset[];
};

export type UpdateCenterInstalledVersion = {
  switchBlockedReason?: string | null;
  version: string;
  current: boolean;
  previous: boolean;
};

export type DashboardSummary = {
  generatedAt: string;
  totalBalance: number;
  totalUsed: number;
  todaySpend: number;
  todayReward: number;
  activeAccounts: number;
  totalAccounts: number;
  todayCheckin: { success: number; failed: number; total: number };
  proxy24h: { success: number; failed: number; total: number; totalTokens: number };
  performance: { windowSeconds: number; requestsPerMinute: number; tokensPerMinute: number };
};

export type UpdateCenterStatus = {
  currentChannel?: 'stable' | 'development' | null;
  updateAction?: 'upgrade' | 'switch' | null;
  updateBlockedReason?: string | null;
  supported: boolean;
  mode: string;
  reason: string | null;
  currentVersion: string;
  latestRelease: UpdateCenterRelease | null;
  installedVersions: UpdateCenterInstalledVersion[];
  updateState: 'idle' | 'checking' | 'downloading' | 'staging' | 'switching' | 'restarting' | 'healthy' | 'failed' | 'rolled_back' | 'unsupported';
  restartPending: boolean;
  canUpdate: boolean;
  canRollback: boolean;
  lastError: string | null;
  config: UpdateCenterConfig;
  runningTask?: { id: string; status: string; logs?: Array<{ message: string }> } | null;
  lastFinishedTask?: { id: string; status: string; finishedAt?: string | null; error?: string | null } | null;
  runtime?: Record<string, unknown> | null;
};

export type ProxyLogStatusFilter = "all" | "success" | "failed";
export type ProxyLogClientConfidence = "exact" | "heuristic" | "unknown" | null;
export type ProxyLogUsageSource = "upstream" | "self-log" | "unknown" | null;

export type ProxyLogBillingDetails = {
  quotaType: number;
  usage: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    cacheReadTokens: number;
    cacheCreationTokens: number;
    billablePromptTokens: number;
    promptTokensIncludeCache: boolean | null;
  };
  pricing: {
    modelRatio: number;
    completionRatio: number;
    cacheRatio: number;
    cacheCreationRatio: number;
    groupRatio: number;
    minPromptTokens?: number;
    directPrices?: {
      outputPerMillion: number;
      cacheReadPerMillion?: number;
      cacheCreationPerMillion?: number;
    };
  };
  breakdown: {
    inputPerMillion: number;
    outputPerMillion: number;
    cacheReadPerMillion: number;
    cacheCreationPerMillion: number;
    inputCost: number;
    outputCost: number;
    cacheReadCost: number;
    cacheCreationCost: number;
    totalCost: number;
  };
} | null;

export type ProxyLogListItem = {
  protocol?: ProxyProtocolLog;
  id: number;
  createdAt: string;
  modelRequested: string;
  modelActual: string;
  status: string;
  latencyMs: number;
  isStream?: boolean | null;
  firstByteLatencyMs?: number | null;
  totalTokens: number | null;
  retryCount: number;
  accountId?: number | null;
  siteId?: number | null;
  username?: string | null;
  siteName?: string | null;
  siteUrl?: string | null;
  errorMessage?: string | null;
  downstreamKeyId?: number | null;
  downstreamKeyName?: string | null;
  downstreamKeyGroupName?: string | null;
  downstreamKeyTags?: string[];
  clientFamily?: string | null;
  clientAppId?: string | null;
  clientAppName?: string | null;
  clientConfidence?: ProxyLogClientConfidence;
  usageSource?: ProxyLogUsageSource;
  promptTokens?: number | null;
  completionTokens?: number | null;
  estimatedCost?: number | null;
};

export type ProxyLogDetail = ProxyLogListItem & {
  routeId?: number | null;
  channelId?: number | null;
  httpStatus?: number | null;
  billingDetails?: ProxyLogBillingDetails;
};

export type ProxyLogsSummary = {
  totalCount: number;
  successCount: number;
  failedCount: number;
  totalCost: number;
  totalTokensAll: number;
};

export type ProxyLogsQuery = {
  limit?: number;
  offset?: number;
  status?: ProxyLogStatusFilter;
  search?: string;
  client?: string;
  siteId?: number;
  from?: string;
  to?: string;
};

export type ProxyLogClientOption = {
  value: string;
  label: string;
};

export type ProxyLogsResponse = {
  items: ProxyLogListItem[];
  total: number;
  page: number;
  pageSize: number;
  clientOptions: ProxyLogClientOption[];
  summary: ProxyLogsSummary;
};

export type ProxyDebugTraceListItem = {
  id: number;
  createdAt: string;
  downstreamPath: string;
  clientKind?: string | null;
  sessionId?: string | null;
  requestedModel?: string | null;
  selectedChannelId?: number | null;
  finalStatus?: string | null;
  finalHttpStatus?: number | null;
  finalUpstreamPath?: string | null;
};

export type ProxyDebugTraceDetail = {
  trace: {
    id: number;
    createdAt?: string | null;
    updatedAt?: string | null;
    downstreamPath?: string | null;
    clientKind?: string | null;
    sessionId?: string | null;
    traceHint?: string | null;
    requestedModel?: string | null;
    stickySessionKey?: string | null;
    stickyHitChannelId?: number | null;
    selectedChannelId?: number | null;
    selectedRouteId?: number | null;
    selectedAccountId?: number | null;
    selectedSiteId?: number | null;
    selectedSitePlatform?: string | null;
    endpointCandidatesJson?: string | null;
    endpointRuntimeStateJson?: string | null;
    decisionSummaryJson?: string | null;
    requestHeadersJson?: string | null;
    requestBodyJson?: string | null;
    finalStatus?: string | null;
    finalHttpStatus?: number | null;
    finalUpstreamPath?: string | null;
    finalResponseHeadersJson?: string | null;
    finalResponseBodyJson?: string | null;
  };
  attempts: Array<{
    id: number;
    attemptIndex: number;
    endpoint: string;
    requestPath: string;
    targetUrl: string;
    runtimeExecutor?: string | null;
    requestHeadersJson?: string | null;
    requestBodyJson?: string | null;
    responseStatus?: number | null;
    responseHeadersJson?: string | null;
    responseBodyJson?: string | null;
    rawErrorText?: string | null;
    recoverApplied?: boolean | null;
    downgradeDecision?: boolean | null;
    downgradeReason?: string | null;
    memoryWriteJson?: string | null;
    createdAt?: string | null;
  }>;
};

export type ProxyDebugTracesResponse = {
  items: ProxyDebugTraceListItem[];
};

export type OAuthProviderInfo = {
  provider: string;
  label: string;
  platform: string;
  enabled: boolean;
  loginType: "oauth";
  requiresProjectId: boolean;
  supportsDirectAccountRouting: boolean;
  supportsCloudValidation: boolean;
  supportsNativeProxy: boolean;
};

export type OAuthProvidersResponse = {
  providers: OAuthProviderInfo[];
  defaults?: {
    systemProxyConfigured?: boolean;
  };
};

export type OAuthRouteUnitStrategy = "round_robin" | "stick_until_unavailable";

export type OAuthRouteUnitSummary = {
  id?: number;
  routeUnitId?: number;
  name: string;
  strategy: OAuthRouteUnitStrategy;
  memberCount: number;
};

export type OAuthRouteParticipation =
  | {
      kind: "single";
    }
  | ({
      kind: "route_unit";
    } & OAuthRouteUnitSummary);

export type OAuthStartInstructions = {
  redirectUri: string;
  callbackPort: number;
  callbackPath: string;
  manualCallbackDelayMs: number;
  sshTunnelCommand?: string;
  sshTunnelKeyCommand?: string;
};

export type OAuthStartResponse = {
  provider: string;
  state: string;
  authorizationUrl: string;
  instructions: OAuthStartInstructions;
};

export type OAuthSessionInfo = {
  provider: string;
  state: string;
  status: "pending" | "prepared" | "success" | "error";
  accountId?: number;
  siteId?: number;
  identityRevision?: number;
  error?: string;
};

export type OAuthQuotaWindowInfo = {
  supported: boolean;
  limit?: number | null;
  used?: number | null;
  remaining?: number | null;
  resetAt?: string | null;
  message?: string | null;
};

export type OAuthQuotaInfo = {
  status: "supported" | "unsupported" | "error";
  source: "official" | "reverse_engineered";
  lastSyncAt?: string | null;
  lastError?: string | null;
  providerMessage?: string | null;
  subscription?: {
    planType?: string | null;
    activeStart?: string | null;
    activeUntil?: string | null;
  } | null;
  windows: {
    fiveHour: OAuthQuotaWindowInfo;
    sevenDay: OAuthQuotaWindowInfo;
  };
  lastLimitResetAt?: string | null;
};

export type OAuthConnectionInfo = {
  accountId: number;
  accountStatus?: string | null;
  siteId: number;
  provider: string;
  username?: string | null;
  email?: string | null;
  accountKey?: string | null;
  planType?: string | null;
  projectId?: string | null;
  modelCount: number;
  modelsPreview: string[];
  status: "healthy" | "abnormal";
  quota?: OAuthQuotaInfo | null;
  routeChannelCount?: number;
  lastModelSyncAt?: string | null;
  lastModelSyncError?: string | null;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
  routeUnit?: OAuthRouteUnitSummary | null;
  routeParticipation?: OAuthRouteParticipation | null;
  site?: { id: number; name: string; url: string; platform: string; status?: string } | null;
};

export type OAuthConnectionsResponse = {
  items: OAuthConnectionInfo[];
  total: number;
  limit: number;
  offset: number;
};

export type OAuthQuotaBatchRefreshResponse = {
  success: boolean;
  refreshed: number;
  failed: number;
  items: Array<{
    accountId: number;
    success: boolean;
    quota?: OAuthQuotaInfo;
    error?: string;
  }>;
};

export type OAuthImportResponse = {
  success: boolean;
  imported: number;
  skipped: number;
  failed: number;
  items: Array<{
    name: string;
    status: "imported" | "skipped" | "failed";
    accountId?: number;
    provider?: string;
    message?: string;
  }>;
};

export type OAuthRouteUnitMutationResponse = {
  success: boolean;
  routeUnit?: OAuthRouteUnitSummary;
};

export type DownstreamApiKeyTrendBucket = {
  startUtc: string | null;
  totalRequests: number;
  successRequests: number;
  failedRequests: number;
  successRate: number | null;
  totalTokens: number;
  totalCost: number;
};

export type DownstreamApiKeyTrendResponse = {
  success: boolean;
  range: "24h" | "7d" | "all";
  item: {
    id: number;
    name: string;
  };
  bucketSeconds: number;
  timeZone?: string | null;
  buckets: DownstreamApiKeyTrendBucket[];
};

export type SiteCheckinPreset = {
  id: string;
  label: string;
  platform: string;
  automationMode: string;
  rewardKind: string;
};

type ManagementTokenReceipt = Pick<ManagementToken, 'id' | 'accountId' | 'revision'> & {
  success: true;
  coverageRefresh?: unknown;
};

type UnconfirmedPanelTokenReceipt = {
  success: true;
  committed: true;
  createdViaUpstream: true;
  synced: true;
  accountId: number;
  local: 'unconfirmed';
  message: string;
  coverageRefresh?: unknown;
};

export type AuthInfo = { masked: string };

function parseAuthInfo(value: unknown): AuthInfo {
  if (typeof value !== 'object' || value === null || !('masked' in value) || typeof value.masked !== 'string') {
    throw new Error('服务器返回了无效的认证信息');
  }
  return { masked: value.masked };
}

export const api = {
  // Sites
  addManagementSite: (data: Record<string, unknown>, options: ApiRequestOptions = {}) => request('/api/sites?view=management', { ...options, method: 'POST', body: JSON.stringify(data) }),
  updateManagementSite: (id: number, data: Record<string, unknown>, options: ApiRequestOptions = {}, scope: 'ordinary' | 'oauth' = 'ordinary') =>
    request<{ success: true; id: number }>(`/api/sites/${id}?view=management&scope=${scope}`, { ...options, method: 'PUT', body: JSON.stringify(data) }),
  addManagementAccount: (data: Record<string, unknown>, options: ApiRequestOptions = {}) => createAccountResource('/api/accounts?view=management', data, options),
  loginManagementAccount: (data: Record<string, unknown>, options: ApiRequestOptions = {}) => request('/api/accounts/login?view=management', { ...options, method: 'POST', body: JSON.stringify(data) }),
  updateManagementAccount: (id: number, data: Record<string, unknown>, options: ApiRequestOptions = {}) => request<{ success: true; id: number; identityRevision: number; coverageRefresh?: unknown }>(`/api/accounts/${id}?view=management`, { ...options, method: 'PUT', body: JSON.stringify(data) }),
  rebindManagementAccountSession: (id: number, data: { accessToken: string; platformUserId: number; status?: 'disabled'; refreshToken?: string; tokenExpiresAt?: string; expectedIdentityRevision: number }, options: ApiRequestOptions = {}) => request<{ success: true; identityRevision: number }>(`/api/accounts/${id}/rebind-session?view=management`, { ...options, method: 'POST', body: JSON.stringify(data) }),
  createManagementDownstreamKey: (data: Record<string, unknown>, options: ApiRequestOptions = {}) => request('/api/downstream-keys?view=management', { ...options, method: 'POST', body: JSON.stringify(data) }),
  updateManagementDownstreamKey: (id: number, data: Record<string, unknown>, options: ApiRequestOptions = {}) => request(`/api/downstream-keys/${id}?view=management`, { ...options, method: 'PUT', body: JSON.stringify(data) }),
  getManagementSites: (options: ApiRequestOptions = {}) => request<ManagementSite[]>("/api/sites?view=management", options),
  getManagementAccounts: (refresh = false, options: ApiRequestOptions = {}) => request<ManagementAccountsResponse>(`/api/accounts?view=management${refresh ? "&refresh=1" : ""}`, options),
  getSites: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/sites", requestOptions),
  detectSiteCheckin: (siteId: number, requestOptions: ApiRequestOptions = {}) =>
    request<CheckinDetection>(`/api/sites/${siteId}/checkin-detect`, {
      ...requestOptions,
      method: "POST",
    }),
  getSiteCheckinPresets: (signal?: AbortSignal) =>
    request<SiteCheckinPreset[]>("/api/sites/checkin-presets", { signal }),
  addSite: (data: any, requestOptions: ApiRequestOptions = {}) =>
    request("/api/sites", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  updateSite: (id: number, data: any, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/sites/${id}?scope=ordinary`, {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  deleteSite: (id: number, requestOptions: ApiRequestOptions = {}, scope?: "ordinary") =>
    request(`/api/sites/${id}${buildQueryString({ scope })}`, { ...requestOptions, method: "DELETE" }),
  batchUpdateSites: (data: any, requestOptions: ApiRequestOptions = {}, scope?: "ordinary") =>
    request<{ success: true; successIds: number[]; failedItems: Array<{ id: number; message: string }> }>(`/api/sites/batch${buildQueryString({ scope })}`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  detectSite: (url: string, requestOptions: ApiRequestOptions = {}) =>
    request("/api/sites/detect", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({ url }),
    }),
  getSiteDisabledModels: (
    siteId: number,
    requestOptions: ApiRequestOptions = {},
  ) => request(`/api/sites/${siteId}/disabled-models`, requestOptions),
  updateSiteDisabledModels: (
    siteId: number,
    models: string[],
    requestOptions: ApiRequestOptions = {},
    scope?: "ordinary",
  ) =>
    request(`/api/sites/${siteId}/disabled-models${buildQueryString({ scope })}`, {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify({ models }),
    }),
  getSiteAvailableModels: (
    siteId: number,
    requestOptions: ApiRequestOptions = {},
  ) => request(`/api/sites/${siteId}/available-models`, requestOptions),
  // 这个流由站点选择连接。指定账号时走 probe-now，不能静默忽略用户选择的账号。
  streamSiteProbe: async (
    siteId: number,
    params: { scope: 'single' | 'all'; modelName?: string; latencyThresholdMs?: number },
    onProgress: (tested: number, total: number, detail?: SiteProbeDetail) => void,
    { signal }: ApiRequestOptions = {},
  ) => {
    const session = getAuthSession();
    const query = buildQueryString({ ...params, siteScope: 'ordinary' });
    const stream = siteProbeStream(onProgress);
    try {
      const response = await fetchApiResponse(`/api/sites/${siteId}/probe-stream${query}`, {
        headers: { Accept: 'text/event-stream' }, signal, timeoutMs: 0, cache: 'no-store',
      });
      await readSse(response, session, signal ?? undefined, stream.accept, probeMessage());
      return stream.finish();
    } catch (error) {
      throwProbeError(error);
    }
  },
  probeSiteNow: (
    siteId: number,
    options?: {
      scope?: "single" | "all";
      modelName?: string;
      accountId?: number;
      latencyThresholdMs?: number;
    },
    requestOptions: ApiRequestOptions = {},
    scope?: "ordinary",
  ) =>
    request<unknown>(`/api/sites/${siteId}/probe-now${buildQueryString({ scope })}`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(options || {}),
      timeoutMs:
        requestOptions.timeoutMs ??
        (options?.scope === "all" ? 120_000 : 30_000),
    }).then(readProbeResult).catch(throwProbeError),

  // Accounts
  refreshAccountCoverage: (id: number, expectedRevision: number, options: ApiRequestOptions = {}) => request(`/api/accounts/${id}/coverage`, { ...options, method: "POST", body: JSON.stringify({ expectedRevision }), timeoutMs: options.timeoutMs ?? 120_000 }),
  changeAccountIdentity: (id: number, data: { siteId: number; credentialMode: "session" | "apikey"; accessToken: string; platformUserId?: number; proxyUrl?: string | null; expectedRevision: number; operationKey: string }, options: ApiRequestOptions = {}) => request<{ committed: true; resourceId: number; revision: number }>(`/api/accounts/${id}/identity-change`, { ...options, method: "POST", body: JSON.stringify(data) }),
  reassignAccountToken: (id: number, data: { accountId: number; token: string; expectedRevision: number; targetIdentityRevision: number; operationKey: string }, options: ApiRequestOptions = {}) => request<{ committed: true; resourceId: number; revision: number }>(`/api/account-tokens/${id}/reassign`, { ...options, method: "POST", body: JSON.stringify(data) }),
  getAccounts: async (
    params?: { includeOauth?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) => {
    const result = await request<any>(
      `/api/accounts${buildQueryString(params)}`,
      requestOptions,
    );
    return Array.isArray(result?.accounts) ? result.accounts : result;
  },
  getAccountsSnapshot: async (
    options?: { refresh?: boolean; includeOauth?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) => {
    const snapshot = await request<{
      generatedAt: string;
      accounts?: unknown;
      sites?: unknown;
    }>(
      `/api/accounts${buildQueryString({ refresh: options?.refresh ? 1 : undefined, includeOauth: options?.includeOauth })}`,
      requestOptions,
    );
    return {
      ...snapshot,
      accounts: Array.isArray(snapshot?.accounts) ? snapshot.accounts : [],
      sites: Array.isArray(snapshot?.sites) ? snapshot.sites : [],
    };
  },
  addAccount: (data: any, requestOptions: ApiRequestOptions = {}) =>
    createAccountResource('/api/accounts', data, requestOptions),
  loginAccount: (
    data: {
      accountId?: number;
      siteId: number;
      username: string;
      password: string;
      status?: "active" | "disabled";
      displayName?: string;
      note?: string;
      proxyUrl?: string | null;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/accounts/login", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  verifyToken: (
    data: {
      siteId: number;
      accountId?: number;
      accessToken: string;
      platformUserId?: number;
      credentialMode?: "auto" | "session" | "apikey";
      proxyUrl?: string | null;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/accounts/verify-token", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  rebindAccountSession: (
    id: number,
    data: {
      accessToken: string;
      platformUserId?: number;
      refreshToken?: string;
      tokenExpiresAt?: number;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/accounts/${id}/rebind-session`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  updateAccount: (
    id: number,
    data: any,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/accounts/${id}`, {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  deleteAccount: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/accounts/${id}`, { ...requestOptions, method: "DELETE" }),
  batchUpdateAccounts: (data: any, requestOptions: ApiRequestOptions = {}) =>
    request("/api/accounts/batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  refreshBalance: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/accounts/${id}/balance`, {
      ...requestOptions,
      method: "POST",
    }),
  getManagementAccountModels: (id: number, options: ApiRequestOptions = {}) => request<{ siteId: number; siteName: string; models: Array<{ name: string; latencyMs: number | null; disabled: boolean; isManual: boolean }>; totalCount: number; disabledCount: number }>(`/api/accounts/${id}/models`, options),
  getAccountModels: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/accounts/${id}/models`, requestOptions),
  addAccountAvailableModels: (
    accountId: number,
    models: string[],
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/accounts/${accountId}/models/manual`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({ models }),
    }),
  removeAccountManualModels: (
    accountId: number,
    models: string[],
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/accounts/${accountId}/models/manual`, {
      ...requestOptions,
      method: "DELETE",
      body: JSON.stringify({ models }),
    }),
  refreshAccountHealth: (
    data?: { accountId?: number; wait?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/accounts/health/refresh", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data || {}),
      timeoutMs: requestOptions.timeoutMs ?? (data?.wait ? 150_000 : 30_000),
    }),

  // Account tokens
  manageOpenRouterKeys: async (data: OpenRouterKeyScope & OpenRouterKeyAction, options: ApiRequestOptions = {}) => {
    const uncertain = '结果未确认，请刷新列表核对';
    try {
      const result = await request<OpenRouterKeyResult>('/api/account-tokens/openrouter', {
        ...options, method: 'POST', body: JSON.stringify(data), timeoutMs: options.timeoutMs ?? 60_000,
      });
      if (data.action === 'list' ? !('items' in result && Array.isArray(result.items)) : !('item' in result)) {
        throw new Error('OpenRouter 返回的数据格式无效');
      }
      return result;
    } catch (error) {
      if (data.action === 'list' || options.signal?.aborted) throw error;
      if (error instanceof ApiError && error.status !== 408 && typeof error.payload === 'object'
        && error.payload && 'success' in error.payload && error.payload.success === false) throw error;
      throw new ApiError(502, uncertain, { refreshRequired: true });
    }
  },
  getManagementAccountTokens: (accountId?: number, options: ApiRequestOptions = {}) => request<ManagementToken[]>(`/api/account-tokens${accountId ? `?accountId=${accountId}` : ""}`, options),
  getAccountTokens: (
    accountId?: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/account-tokens${accountId ? `?accountId=${accountId}` : ""}`,
      requestOptions,
    ),
  addAccountToken: (data: any, requestOptions: ApiRequestOptions = {}) =>
    createAccountResource('/api/account-tokens', data, requestOptions),
  addManagementAccountToken: (data: Record<string, unknown>, options: ApiRequestOptions = {}): Promise<ManagementTokenReceipt | UnconfirmedPanelTokenReceipt> =>
    createAccountResource('/api/account-tokens?view=management', data, options),
  updateManagementAccountToken: (id: number, data: Record<string, unknown> & { expectedRevision: number }, options: ApiRequestOptions = {}) =>
    request<ManagementTokenReceipt>(`/api/account-tokens/${id}?view=management`, {
      ...options,
      method: 'PUT',
      body: JSON.stringify(data),
    }),
  updateAccountToken: (
    id: number,
    data: any,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/account-tokens/${id}`, {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  deleteAccountToken: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/account-tokens/${id}`, {
      ...requestOptions,
      method: "DELETE",
    }),
  batchUpdateAccountTokens: (
    data: any,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/account-tokens/batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  getAccountTokenGroups: (
    accountId: number,
    requestOptions: ApiRequestOptions = {},
  ) => request(`/api/account-tokens/groups/${accountId}`, requestOptions),
  setDefaultAccountToken: (
    id: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/account-tokens/${id}/default`, {
      ...requestOptions,
      method: "POST",
    }),
  getAccountTokenValue: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/account-tokens/${id}/value`, requestOptions),
  syncAccountTokens: (
    accountId: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/account-tokens/sync/${accountId}`, {
      ...requestOptions,
      method: "POST",
      timeoutMs: requestOptions.timeoutMs ?? 45_000,
    }),
  syncAllAccountTokens: (
    wait = false,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/account-tokens/sync-all", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(wait ? { wait: true } : {}),
      timeoutMs: requestOptions.timeoutMs ?? (wait ? 150_000 : 30_000),
    }),

  // Check-in
  triggerCheckinAll: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/checkin/trigger", { ...requestOptions, method: "POST" }),
  triggerCheckin: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/checkin/trigger/${id}`, {
      ...requestOptions,
      method: "POST",
    }),
  getCheckinLogs: (params?: string, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/checkin/logs${params ? "?" + params : ""}`, requestOptions),
  updateCheckinSchedule: (
    cron: string,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/checkin/schedule", {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify({ cron }),
    }),

  // Routes
  getManagementRoutes: (options: ApiRequestOptions = {}) =>
    request<ManagedRoute[]>('/api/routes?view=management', options),
  getManagementRouteChannels: (routeId: number, options: ApiRequestOptions = {}) =>
    request<ManagedRouteChannel[]>(`/api/routes/${routeId}/channels?view=management`, options),
  getRoutes: (requestOptions: ApiRequestOptions = {}) =>
    request<ManagedRoute[]>("/api/routes", requestOptions),
  getRoutesLite: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/routes/lite", requestOptions),
  getRoutesSummary: (requestOptions: ApiRequestOptions = {}) =>
    request<RouteSummary[]>("/api/routes/summary", requestOptions),
  getRouteChannels: (routeId: number, requestOptions: ApiRequestOptions = {}) =>
    request<ManagedRouteChannel[]>(`/api/routes/${routeId}/channels`, requestOptions),
  batchAddChannels: (
    routeId: number,
    channels: Array<{
      accountId: number;
      tokenId?: number;
      sourceModel?: string;
    }>,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/routes/${routeId}/channels/batch`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({ channels }),
    }),
  addRoute: (data: RouteWritePayload, requestOptions: ApiRequestOptions = {}) =>
    request<ManagedRoute>("/api/routes", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  updateRoute: (
    id: number,
    data: RouteWritePayload,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/routes/${id}`, {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  routes: {
    defaults: async (options: ApiRequestOptions = {}) => parseContract(
      routeDefaultsSchema,
      await requestRpc(options, (client) => client.routes.defaults.query()),
      ZOD_RESPONSE_ERROR_MESSAGE,
    ),
  },
  matchRouteModels: (pattern: string, requestOptions: ApiRequestOptions = {}) => request<{ matches: string[]; error?: string }>(`/api/routes/match-models?pattern=${encodeURIComponent(pattern)}`, requestOptions),
  copyRoute: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request<{ success: boolean; id: number }>(`/api/routes/${id}/copy`, { ...requestOptions, method: 'POST' }),
  previewRoute: (data: RouteDraftPreview, requestOptions: ApiRequestOptions = {}) =>
    request<{ success: boolean; snapshotAt: string; iterations: number; counts: Record<string, number>; decision: RouteDecision; channelIds: Record<number, number | string> }>('/api/routes/preview', { ...requestOptions, method: 'POST', body: JSON.stringify(data) }),
  deleteRoute: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/routes/${id}`, { ...requestOptions, method: "DELETE" }),
  clearRouteCooldown: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/routes/${id}/cooldown/clear`, {
      ...requestOptions,
      method: "POST",
    }),
  batchUpdateRoutes: (
    data: { ids: number[]; action: "enable" | "disable" },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/routes/batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  addChannel: (
    routeId: number,
    data: any,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/routes/${routeId}/channels`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  updateChannel: (
    id: number,
    data: any,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/channels/${id}`, {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  batchUpdateChannels: (
    updates: Array<{ id: number; priority: number; sortOrder?: number }>,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/channels/batch", {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify({ updates }),
    }),
  deleteChannel: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/channels/${id}`, { ...requestOptions, method: "DELETE" }),
  rebuildRoutes: (
    refreshModels = true,
    wait = false,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/routes/rebuild", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({ refreshModels, ...(wait ? { wait: true } : {}) }),
      timeoutMs: requestOptions.timeoutMs ?? (wait ? 150_000 : 30_000),
    }),
  refreshRouteDecisionSnapshots: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/routes/decision/refresh", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({}),
    }),
  getRouteDecision: (model: string, requestOptions: ApiRequestOptions = {}) =>
    request(
      `/api/routes/decision?model=${encodeURIComponent(model)}`,
      requestOptions,
    ),
  getRouteDecisionsBatch: (
    models: string[],
    options?: { refreshPricingCatalog?: boolean; persistSnapshots?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/routes/decision/batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({
        models,
        ...(options?.refreshPricingCatalog
          ? { refreshPricingCatalog: true }
          : {}),
        ...(options?.persistSnapshots ? { persistSnapshots: true } : {}),
      }),
    }),
  getRouteDecisionsByRouteBatch: (
    items: Array<{ routeId: number; model: string }>,
    options?: { refreshPricingCatalog?: boolean; persistSnapshots?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/routes/decision/by-route/batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({
        items,
        ...(options?.refreshPricingCatalog
          ? { refreshPricingCatalog: true }
          : {}),
        ...(options?.persistSnapshots ? { persistSnapshots: true } : {}),
      }),
    }),
  getRouteWideDecisionsBatch: (
    routeIds: number[],
    options?: { refreshPricingCatalog?: boolean; persistSnapshots?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request<{ success: boolean; decisions: Record<string, RouteDecision> }>("/api/routes/decision/route-wide/batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({
        routeIds,
        ...(options?.refreshPricingCatalog
          ? { refreshPricingCatalog: true }
          : {}),
        ...(options?.persistSnapshots ? { persistSnapshots: true } : {}),
      }),
    }),

  // Stats
  getDashboard: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/stats/dashboard", requestOptions),
  getDashboardSnapshot: (
    options?: { refresh?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request<DashboardSummary>(
      `/api/stats/dashboard${buildQueryString({
        view: "summary",
        ...(options?.refresh ? { refresh: 1 } : {}),
      })}`,
      requestOptions,
    ),
  getDashboardInsights: (
    options?: { refresh?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/stats/dashboard${buildQueryString({
        view: "insights",
        ...(options?.refresh ? { refresh: 1 } : {}),
      })}`,
      requestOptions,
    ),
  getDashboardResourceSummary: (scope: 'all' | 'account' | 'oauth', requestOptions: ApiRequestOptions = {}) => request<import('../shared/routingInsights').DashboardResourceSummary>(`/api/stats/dashboard-resources?scope=${scope}`, requestOptions),
  getResourceCounts: (requestOptions: ApiRequestOptions = {}) => request<import('../shared/routingInsights').ResourceCounts>('/api/stats/resource-counts', requestOptions),
  getRoutingInsights: (scope: 'all' | 'account' | 'oauth', requestOptions: ApiRequestOptions = {}) => request<DashboardInsightResponse>(`/api/stats/routing-insights?scope=${scope}`, requestOptions),
  getInsightLogs: (query: InsightLogQuery, requestOptions: ApiRequestOptions = {}) => {
    const params = new URLSearchParams({ summaryScope: 'filtered' });
    for (const [key, value] of Object.entries(query)) { if (value !== undefined) params.set(key, typeof value === 'boolean' ? value ? '1' : '0' : String(value)); }
    return request<InsightLogsResponse>(`/api/stats/proxy-logs?${params}`, requestOptions);
  },
  getInsightLogDetail: (id: number, requestOptions: ApiRequestOptions = {}) => request<InsightLog>(`/api/stats/proxy-logs/${id}?view=insights`, requestOptions),
  exportInsightLogs: (query: InsightLogQuery, requestOptions: ApiRequestOptions = {}) => {
    const params = buildQueryString(query);
    return withApiResponse(`/api/stats/proxy-logs/export${params}`, requestOptions, async (response) => {
      if (!response.ok) throw await responseError(response);
      return { blob: await response.blob(), count: Number(response.headers.get('x-export-count')), from: response.headers.get('x-export-from'), to: response.headers.get('x-export-to'), timezone: response.headers.get('x-export-timezone') };
    });
  },
  getProxyLogs: (
    params?: ProxyLogsQuery,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/stats/proxy-logs${buildQueryString(params)}`,
      requestOptions,
    ) as Promise<ProxyLogsResponse>,
  getProxyLogsQuery: (
    params?: ProxyLogsQuery,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/stats/proxy-logs${buildQueryString({
        ...params,
        view: "query",
      })}`,
      requestOptions,
    ) as Promise<{
      items: ProxyLogsResponse["items"];
      total: number;
      page: number;
      pageSize: number;
    }>,
  getProxyLogsMeta: (
    params?: Omit<ProxyLogsQuery, "limit" | "offset"> & {
      refresh?: number | boolean;
    },
    requestOptions: ApiRequestOptions = {},
  ) => {
    const refresh =
      params?.refresh === true
        ? 1
        : typeof params?.refresh === "number"
          ? params.refresh
          : undefined;
    const queryParams = {
      ...params,
      view: "meta",
      ...(refresh !== undefined ? { refresh } : {}),
    } as Record<string, string | number | boolean | null | undefined>;
    if (refresh === undefined) delete queryParams.refresh;
    return request(
      `/api/stats/proxy-logs${buildQueryString(queryParams)}`,
      requestOptions,
    ) as Promise<{
      clientOptions: ProxyLogsResponse["clientOptions"];
      summary: ProxyLogsResponse["summary"];
      sites: Array<{ id: number; name: string; status?: string | null }>;
    }>;
  },
  getProxyLogDetail: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(
      `/api/stats/proxy-logs/${id}`,
      requestOptions,
    ) as Promise<ProxyLogDetail>,
  getProxyDebugTraces: (
    params?: { limit?: number },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/stats/proxy-debug/traces${buildQueryString(params)}`,
      requestOptions,
    ) as Promise<ProxyDebugTracesResponse>,
  getProxyDebugTraceDetail: (
    id: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/stats/proxy-debug/traces/${id}`,
      requestOptions,
    ) as Promise<ProxyDebugTraceDetail>,
  checkModels: (accountId: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/models/check/${accountId}`, {
      ...requestOptions,
      method: "POST",
    }),
  getSiteDistribution: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/stats/site-distribution", requestOptions),
  getSiteTrend: (days = 7, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/stats/site-trend?days=${days}`, requestOptions),
  getSiteSnapshot: async (
    days = 7,
    options?: { refresh?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) => {
    const query = buildQueryString({
      days,
      ...(options?.refresh ? { refresh: 1 } : {}),
    });
    const [distribution, trend, sites] = await Promise.all([
      request<{ distribution: any[] }>(
        `/api/stats/site-distribution${query}`,
        requestOptions,
      ),
      request<{ trend: any[] }>(
        `/api/stats/site-trend${query}`,
        requestOptions,
      ),
      request<any[]>("/api/sites", requestOptions),
    ]);
    return {
      generatedAt: new Date().toISOString(),
      distribution: Array.isArray(distribution?.distribution)
        ? distribution.distribution
        : [],
      trend: Array.isArray(trend?.trend) ? trend.trend : [],
      sites: Array.isArray(sites) ? sites : [],
    };
  },
  getModelBySite: (
    siteId?: number,
    days = 7,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/stats/model-by-site?${siteId ? `siteId=${siteId}&` : ""}days=${days}`,
      requestOptions,
    ),

  // Search
  search: (query: string, requestOptions: ApiRequestOptions = {}) =>
    request("/api/search", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({ query, limit: 20 }),
    }),

  // OAuth
  getOAuthProviders: (requestOptions: ApiRequestOptions = {}) =>
    request(
      "/api/oauth/providers",
      requestOptions,
    ) as Promise<OAuthProvidersResponse>,
  startOAuthProvider: (
    provider: string,
    data?: {
      accountId?: number;
      initialStatus?: "active" | "disabled";
      identityChange?: { accountId: number; siteId: number; expectedRevision: number };
      projectId?: string;
      proxyUrl?: string | null;
      useSystemProxy?: boolean;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/oauth/providers/${encodeURIComponent(provider)}/start`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data || {}),
    }) as Promise<OAuthStartResponse>,
  commitOAuthIdentity: (state: string, options: ApiRequestOptions = {}) => request<{ committed: true; resourceId: number; revision: number }>(`/api/oauth/sessions/${encodeURIComponent(state)}/commit-identity`, { ...options, method: "POST" }),
  getOAuthSession: (state: string, requestOptions: ApiRequestOptions = {}) =>
    request(
      `/api/oauth/sessions/${encodeURIComponent(state)}`,
      requestOptions,
    ) as Promise<OAuthSessionInfo>,
  submitOAuthManualCallback: (
    state: string,
    callbackUrl: string,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/oauth/sessions/${encodeURIComponent(state)}/manual-callback`,
      {
        ...requestOptions,
        method: "POST",
        body: JSON.stringify({ callbackUrl }),
      },
    ) as Promise<{ success: true }>,
  getManagementOAuthConnections: (params: { limit?: number; offset?: number; accountId?: number; siteId?: number }, options: ApiRequestOptions = {}) => request<OAuthConnectionsResponse>(`/api/oauth/connections${buildQueryString({ ...params, view: "management" })}`, options),
  getOAuthConnections: (
    params?: { limit?: number; offset?: number; beforeId?: number; accountId?: number },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/oauth/connections${buildQueryString(params)}`,
      requestOptions,
    ) as Promise<OAuthConnectionsResponse>,
  refreshOAuthConnectionQuota: (
    accountId: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/oauth/connections/${accountId}/quota/refresh`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({}),
    }) as Promise<{ success: true; quota: OAuthQuotaInfo }>,
  refreshOAuthConnectionQuotaBatch: (
    accountIds: number[],
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/oauth/connections/quota/refresh-batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({ accountIds }),
    }) as Promise<OAuthQuotaBatchRefreshResponse>,
  updateOAuthConnectionProxy: (
    accountId: number,
    data: { proxyUrl?: string | null; useSystemProxy?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/oauth/connections/${accountId}/proxy`, {
      ...requestOptions,
      method: "PATCH",
      body: JSON.stringify(data),
    }) as Promise<{ success: true }>,
  rebindOAuthConnection: (
    accountId: number,
    data?: { proxyUrl?: string | null; useSystemProxy?: boolean },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/oauth/connections/${accountId}/rebind`, {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data || {}),
    }) as Promise<OAuthStartResponse>,
  deleteOAuthConnection: (
    accountId: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/oauth/connections/${accountId}`, {
      ...requestOptions,
      method: "DELETE",
    }) as Promise<{ success: true }>,
  importOAuthConnections: (
    data: Record<string, unknown>,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/oauth/import", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(Array.isArray(data.items) ? data : { data }),
    }) as Promise<OAuthImportResponse>,
  createOAuthRouteUnit: (
    data: {
      accountIds: number[];
      name: string;
      strategy: OAuthRouteUnitStrategy;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/oauth/route-units", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }) as Promise<OAuthRouteUnitMutationResponse>,
  updateOAuthRouteUnit: (
    routeUnitId: number,
    data: { name: string; strategy: OAuthRouteUnitStrategy },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/oauth/route-units/${routeUnitId}`, {
      ...requestOptions,
      method: "PATCH",
      body: JSON.stringify(data),
    }) as Promise<OAuthRouteUnitMutationResponse>,
  deleteOAuthRouteUnit: (
    routeUnitId: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/oauth/route-units/${routeUnitId}`, {
      ...requestOptions,
      method: "DELETE",
    }) as Promise<{ success: true }>,

  getCheckinQuery: async (query: RecordQuery & { includeDetached?: boolean }, options: ApiRequestOptions = {}) =>
    parseContract(checkinQuerySchema, await request<unknown>(
      `/api/checkin/logs${buildQueryString({ ...query, view: 'query', includeDetached: query.includeDetached === false ? 0 : 1 })}`,
      options,
    ), ZOD_RESPONSE_ERROR_MESSAGE),
  triggerCheckinBatch: (accountIds: number[], options: ApiRequestOptions = {}) => request<unknown>('/api/checkin/trigger', { ...options, method: 'POST', body: JSON.stringify({ accountIds }) }),
  getEventsQuery: async (query: RecordQuery, options: ApiRequestOptions = {}) => parseContract(eventsQuerySchema, await request<unknown>(`/api/events${buildQueryString({ ...query, view: 'query' })}`, options), ZOD_RESPONSE_ERROR_MESSAGE),
  getAnnouncementDetail: async (id: number, options: ApiRequestOptions = {}) => parseContract(announcementItemSchema, await request<unknown>(`/api/site-announcements/${id}`, options), ZOD_RESPONSE_ERROR_MESSAGE),
  getAnnouncementsQuery: async (query: RecordQuery, options: ApiRequestOptions = {}) => parseContract(announcementsQuerySchema, await request<unknown>(`/api/site-announcements${buildQueryString({ ...query, view: 'query' })}`, options), ZOD_RESPONSE_ERROR_MESSAGE),
  markEventsRead: (ids: number[], options: ApiRequestOptions = {}) => request<unknown>('/api/events/read-batch', { ...options, method: 'POST', body: JSON.stringify({ ids }) }),
  markAnnouncementsRead: (ids: number[], options: ApiRequestOptions = {}) => request<unknown>('/api/site-announcements/read-batch', { ...options, method: 'POST', body: JSON.stringify({ ids }) }),
  getWorkspaceInfo: (options: ApiRequestOptions = {}) => request<{ workspaceName: string }>('/api/settings/workspace', options),
  getOperationsSettings: async (options: ApiRequestOptions = {}) => parseContract(runtimeSettingsSchema, await request<unknown>('/api/settings/runtime', options), ZOD_RESPONSE_ERROR_MESSAGE),
  updateOperationsSettings: (data: RuntimeSettingsPayload, options: ApiRequestOptions = {}) =>
    request('/api/settings/runtime?view=management', {
      ...options,
      method: 'PUT',
      timeoutMs: options.timeoutMs ?? 0,
      body: JSON.stringify(data),
    }),
  applyRuntimeSettings: (options: ApiRequestOptions = {}) => request<unknown>('/api/settings/runtime/apply', { ...options, method: 'POST' }),
  getOperationsWebdav: async (options: ApiRequestOptions = {}) => parseContract(webdavSchema, await request<unknown>('/api/settings/backup/webdav', options), ZOD_RESPONSE_ERROR_MESSAGE),

  // Events
  getEvents: (params?: string, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/events${params ? "?" + params : ""}`, requestOptions),
  getEventCount: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/events/count", requestOptions),
  markEventRead: (id: number, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/events/${id}/read`, { ...requestOptions, method: "POST" }),
  markAllEventsRead: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/events/read-all", { ...requestOptions, method: "POST" }),
  clearEvents: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/events", { ...requestOptions, method: "DELETE" }),
  getSiteAnnouncements: (
    params?: string,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/site-announcements${params ? "?" + params : ""}`,
      requestOptions,
    ),
  markSiteAnnouncementRead: (
    id: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/site-announcements/${id}/read`, {
      ...requestOptions,
      method: "POST",
    }),
  markAllSiteAnnouncementsRead: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/site-announcements/read-all", {
      ...requestOptions,
      method: "POST",
    }),
  clearSiteAnnouncements: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/site-announcements", { ...requestOptions, method: "DELETE" }),
  syncSiteAnnouncements: (
    payload?: { siteId?: number },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/site-announcements/sync", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(payload || {}),
    }),
  getTasks: (limit = 50, requestOptions: ApiRequestOptions = {}) =>
    request(
      `/api/tasks?limit=${Math.max(1, Math.min(200, Math.trunc(limit)))}`,
      requestOptions,
    ),
  getTask: (id: string, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/tasks/${encodeURIComponent(id)}`, requestOptions),

  // Auth management
  validateAuthToken: (token: string, options: ApiRequestOptions = {}) =>
    withApiResponse(
      "/api/settings/auth/info",
      options,
      async (response) => {
        if (!response.ok) throw await responseError(response);
        return parseAuthInfo(await response.json());
      },
      token.trim(),
    ),
  getAuthInfo: async (options: ApiRequestOptions = {}) =>
    parseAuthInfo(await request<unknown>("/api/settings/auth/info", options)),
  changeAuthToken: async (
    oldToken: string,
    newToken: string,
    options: ApiRequestOptions = {},
  ) => {
    const session = getAuthSession();
    const result = await request<{ success: boolean; message?: string }>(
      "/api/settings/auth/change",
      {
        ...options,
        method: "POST",
        body: JSON.stringify({ oldToken, newToken }),
      },
    );
    if (result.success === true && isCurrentAuthSession(session))
      persistAuthSession(undefined, newToken);
    return result;
  },
  getRuntimeSettings: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/runtime", requestOptions),
  getBrandList: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/brand-list", requestOptions),
  updateRuntimeSettings: (
    data: RuntimeSettingsPayload,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/settings/runtime", {
      ...requestOptions,
      method: "PUT",
      // 保存模型过滤条件会等待服务端的模型刷新和路由重建。
      timeoutMs: requestOptions.timeoutMs ?? (
        data.globalBlockedBrands !== undefined || data.globalAllowedModels !== undefined ? 0 : undefined
      ),
      body: JSON.stringify(data),
    }),
  getRuntimeHealth: (options: ApiRequestOptions = {}) => request<{ status: string; ready: boolean; version: string }>('/healthz', options),
  getUpdateCenterStatus: (requestOptions: ApiRequestOptions = {}) =>
    request<UpdateCenterStatus>("/api/update-center/status", requestOptions),
  saveUpdateCenterConfig: (
    data: Partial<UpdateCenterConfig>,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/update-center/config", {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  checkUpdateCenter: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/update-center/check", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({}),
    }),
  deployUpdateCenter: (
    data: { targetVersion?: string; targetTag?: string },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/update-center/deploy", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  rollbackUpdateCenter: (
    data: { targetVersion?: string; targetRevision?: string },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/update-center/rollback", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  streamUpdateCenterTaskLogs: (
    taskId: string,
    handlers: UpdateCenterTaskStreamHandlers,
  ) =>
    streamSse(
      `/api/update-center/tasks/${encodeURIComponent(taskId)}/stream`,
      handlers,
    ),
  testSystemProxy: (
    data: SystemProxyTestRequest,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/settings/system-proxy/test", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
      timeoutMs: requestOptions.timeoutMs ?? 20_000,
    }),
  getRuntimeDatabaseConfig: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/database/runtime", requestOptions),
  updateRuntimeDatabaseConfig: (
    data: {
      dialect: "sqlite" | "mysql" | "postgres";
      connectionString: string;
      ssl?: boolean;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/settings/database/runtime", {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  testExternalDatabaseConnection: (
    data: {
      dialect: "sqlite" | "mysql" | "postgres";
      connectionString: string;
      ssl?: boolean;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/settings/database/test-connection", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  migrateExternalDatabase: (
    data: {
      dialect: "sqlite" | "mysql" | "postgres";
      connectionString: string;
      overwrite?: boolean;
      ssl?: boolean;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/settings/database/migrate", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
      timeoutMs: requestOptions.timeoutMs ?? 120_000,
    }),
  getManagementDownstreamKeys: (options: ApiRequestOptions = {}) => request<{ success: true; items: ManagementDownstreamKey[] }>("/api/downstream-keys?view=management", options),
  resetManagementDownstreamKeyUsage: (id: number, options: ApiRequestOptions = {}) => request(`/api/downstream-keys/${id}/reset-usage?view=management`, { ...options, method: "POST" }),
  getDownstreamKeyValue: (id: number, options: ApiRequestOptions = {}) => request<{ success: true; key: string }>(`/api/downstream-keys/${id}/value`, options),
  getDownstreamApiKeys: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/downstream-keys", requestOptions),
  createDownstreamApiKey: (data: any, requestOptions: ApiRequestOptions = {}) =>
    request("/api/downstream-keys", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  updateDownstreamApiKey: (
    id: number,
    data: any,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/downstream-keys/${id}`, {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  deleteDownstreamApiKey: (
    id: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/downstream-keys/${id}`, {
      ...requestOptions,
      method: "DELETE",
    }),
  batchDownstreamApiKeys: (
    data: {
      ids: number[];
      action: "enable" | "disable" | "delete" | "resetUsage" | "updateMetadata";
      groupOperation?: "keep" | "set" | "clear";
      groupName?: string;
      tagOperation?: "keep" | "append";
      tags?: string[];
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request<{
      success: true;
      successIds: number[];
      failedItems: Array<{ id: number; message: string }>;
    }>("/api/downstream-keys/batch", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  resetDownstreamApiKeyUsage: (
    id: number,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(`/api/downstream-keys/${id}/reset-usage`, {
      ...requestOptions,
      method: "POST",
    }),
  getDownstreamApiKeysSummary: (
    params?: {
      range?: "24h" | "7d" | "all";
      status?: "all" | "enabled" | "disabled";
      search?: string;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request<unknown>(
      `/api/downstream-keys/summary${buildQueryString({ ...params, view: 'management' })}`,
      requestOptions,
    ).then((data) => {
      const result = parseContract(keySummarySchema, data, ZOD_RESPONSE_ERROR_MESSAGE);
      if (params?.range && result.range !== params.range) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
      return result;
    }),
  getDownstreamApiKeyOverview: (
    id: number,
    requestOptions: ApiRequestOptions = {},
  ) => request(`/api/downstream-keys/${id}/overview`, requestOptions),
  getDownstreamApiKeyTrend: (
    id: number,
    params?: { range?: "24h" | "7d" | "all"; timeZone?: string },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request<DownstreamApiKeyTrendResponse>(
      `/api/downstream-keys/${id}/trend${buildQueryString(params)}`,
      requestOptions,
    ),
  exportBackup: (
    type: "all" | "accounts" | "preferences" = "all",
    requestOptions: ApiRequestOptions = {},
  ) =>
    request(
      `/api/settings/backup/export?type=${encodeURIComponent(type)}`,
      requestOptions,
    ),
  importBackup: (data: unknown, requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/backup/import", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({ data }),
    }),
  getBackupWebdavConfig: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/backup/webdav", requestOptions),
  saveBackupWebdavConfig: (
    data: {
      enabled: boolean;
      fileUrl: string;
      username: string;
      password?: string;
      clearPassword?: boolean;
      exportType: "all" | "accounts" | "preferences";
      autoSyncEnabled: boolean;
      autoSyncCron: string;
    },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/settings/backup/webdav", {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  exportBackupToWebdav: (
    type?: "all" | "accounts" | "preferences",
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/settings/backup/webdav/export", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(type ? { type } : {}),
      timeoutMs: requestOptions.timeoutMs ?? 60_000,
    }),
  importBackupFromWebdav: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/backup/webdav/import", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify({}),
      timeoutMs: requestOptions.timeoutMs ?? 60_000,
    }),
  clearRuntimeCache: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/maintenance/clear-cache", {
      ...requestOptions,
      method: "POST",
    }),
  clearUsageData: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/maintenance/clear-usage", {
      ...requestOptions,
      method: "POST",
    }),
  factoryReset: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/maintenance/factory-reset", {
      ...requestOptions,
      method: "POST",
    }),
  /** 传入渠道时只测这一个，否则测试全部已启用的渠道。 */
  testNotification: (channel?: string, requestOptions: ApiRequestOptions = {}) =>
    request("/api/settings/notify/test", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(channel ? { channel } : {}),
    }),

  // Monitor embed
  getMonitorConfig: (requestOptions: ApiRequestOptions = {}) =>
    request<{ ldohCookieConfigured: boolean; ldohCookieMasked: string }>("/api/monitor/config", requestOptions),
  updateMonitorConfig: (
    data: { ldohCookie?: string | null },
    requestOptions: ApiRequestOptions = {},
  ) =>
    request<{ success: boolean; message: string; ldohCookieConfigured: boolean; ldohCookieMasked?: string }>("/api/monitor/config", {
      ...requestOptions,
      method: "PUT",
      body: JSON.stringify(data),
    }),
  initMonitorSession: (requestOptions: ApiRequestOptions = {}) =>
    request<{ success: boolean; expiresAt: string }>("/api/monitor/session", { ...requestOptions, method: "POST" }),

  // Models marketplace
  getModelsMarketplace: (
    options?: {
      refresh?: boolean;
      includePricing?: boolean;
      scope?: 'connected' | 'known';
    },
    requestOptions: ApiRequestOptions = {},
  ) => {
    const params = new URLSearchParams();
    if (options?.refresh) params.set("refresh", "1");
    if (options?.includePricing) params.set("includePricing", "1");
    if (options?.scope) params.set("scope", options.scope);
    const query = params.toString();
    return request<ModelsMarketplaceResponse>(`/api/models/marketplace${query ? `?${query}` : ""}`, {
      ...requestOptions,
      timeoutMs:
        requestOptions.timeoutMs ?? (options?.refresh ? 45_000 : 15_000),
    });
  },
  getModelTokenCandidates: (requestOptions: ApiRequestOptions = {}) =>
    request("/api/models/token-candidates", requestOptions),

  // Simple chat test from admin panel
  startTestChatJob: (
    data: TestChatRequestPayload,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/test/chat/jobs", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  getTestChatJob: (jobId: string, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/test/chat/jobs/${encodeURIComponent(jobId)}`, requestOptions),
  deleteTestChatJob: (jobId: string, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/test/chat/jobs/${encodeURIComponent(jobId)}`, {
      ...requestOptions,
      method: "DELETE",
    }),
  startProxyTestJob: (
    data: ProxyTestRequestEnvelope,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request<ProxyTestJobResponse>("/api/test/proxy/jobs", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
      timeoutMs: requestOptions.timeoutMs ?? resolveProxyTestTimeoutMs(data),
    }),
  getProxyTestJob: (jobId: string, requestOptions: ApiRequestOptions = {}) =>
    request<ProxyTestJobResponse>(
      `/api/test/proxy/jobs/${encodeURIComponent(jobId)}`,
      requestOptions,
    ),
  deleteProxyTestJob: (jobId: string, requestOptions: ApiRequestOptions = {}) =>
    request(`/api/test/proxy/jobs/${encodeURIComponent(jobId)}`, {
      ...requestOptions,
      method: "DELETE",
    }),
  getProxyFileContentDataUrl: async (
    fileId: string,
    options: Pick<RequestOptions, "signal" | "timeoutMs"> = {},
  ) => {
    return withApiResponse(
      `/v1/files/${encodeURIComponent(fileId)}/content`,
      { method: "GET", ...options },
      async (response) => {
        if (!response.ok) throw await responseError(response);
        const mimeType =
          (response.headers.get("content-type") || "application/octet-stream")
            .split(";")[0]
            .trim() || "application/octet-stream";
        const filename = parseContentDispositionFilename(
          response.headers.get("content-disposition"),
        );
        const base64 = arrayBufferToBase64(await response.arrayBuffer());
        return {
          filename,
          mimeType,
          data: `data:${mimeType};base64,${base64}`,
        };
      },
    );
  },
  getProxyTestFileContentDataUrl: (
    fileId: string,
    identity: Pick<ProxyTestRequestEnvelope, 'downstreamKeyId' | 'forcedChannelId'> = {},
    requestOptions: ApiRequestOptions = {},
  ) => request<{ filename: string | null; mimeType: string; data: string }>('/api/test/proxy', {
    ...requestOptions, method: 'POST', body: JSON.stringify({ method: 'GET', path: `/v1/files/${encodeURIComponent(fileId)}/content`, requestKind: 'empty', ...identity }),
  }),
  testProxy: proxyTestRequest,
  proxyTest: proxyTestRequest,
  testChat: (
    data: TestChatRequestPayload,
    requestOptions: ApiRequestOptions = {},
  ) =>
    request("/api/test/chat", {
      ...requestOptions,
      method: "POST",
      body: JSON.stringify(data),
    }),
  testProxyStream: proxyTestStreamRequest,
  consumeProxyTestEvents,
  proxyTestStream: proxyTestStreamRequest,
  testChatStream: async (
    data: TestChatRequestPayload,
    signal?: AbortSignal,
  ) => {
    return fetchApiResponse("/api/test/chat/stream", {
      method: "POST",
      timeoutMs: 0,
      signal,
      body: JSON.stringify(data),
    });
  },
};
