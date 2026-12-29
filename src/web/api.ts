import { oauthSessionNotFoundMessage } from '../shared/oauthRecovery.js';
import { oauthCommands, oauthOperations } from '../shared/oauthOperations.js';
import { oauthSessionEventSchema, oauthSessionIdSchema, type OAuthSessionSnapshot } from '../shared/oauthSession.js';
import {
  accountOperations, accountIdSchema, accountModelsSchema, identityResultSchema, coverageResultSchema,
  editResultSchema, loginResultSchema, healthResultSchema, balanceResultSchema, balanceConversionsSchema,
} from '../shared/accountOperations.js';
import { createTRPCClient, httpLink, isTRPCClientError, type TRPCClient } from '@trpc/client';
import type { AppRouter } from '../server/trpc/router.js';
import { resolveOfficialBalanceProvider } from '../shared/officialBalance.js';
import { routeDefaultsSchema } from '../shared/routeDefaults.js';
import type { ProxyProtocolLog } from '../shared/proxyLogMeta.js';
import { probeMessage, readProbeResult, siteProbeStream } from './domain/siteProbe.js';
import { reconnectDelay, createTaskWatcher, TaskUnverifiedError } from './domain/taskSubscription.js';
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
import type { ProtocolRoutingMode } from '../shared/tokenRouteContract';
import type { z } from 'zod';
import { batchOutcomeSchema, parseBatchResult, runIdBatches, type BatchOutcome, type BatchResult } from '../shared/batchWrite.js';
import * as routing from '../shared/routingManagement.js';
export type { RouteSummary, RoutingStrategy, RoutingPreset, RoutingWeights, RouteRoutingConfig, ManagedRoute, ManagedRouteChannel, RouteWritePayload, RouteDraftPreview } from '../shared/routingManagement';
import type { ModelsMarketplaceResponse } from '../shared/modelsMarketplace';
export type { ModelsMarketplaceResponse, MarketplaceModel, MarketplaceAccount, ModelPricingSource } from '../shared/modelsMarketplace';
import type { OpenRouterKeyAction, OpenRouterKeyResult, OpenRouterKeyScope, ManagementAccountsResponse, ManagementToken, ManagementDownstreamKey } from '../shared/managementResources.js';
import type { AdminHttpOperations } from '../shared/generated/adminHttp.js';
import { adminAccountSchemas } from '../shared/adminAccountSchemas.js';
import { siteModelsSchema, siteOperations } from '../shared/siteOperations.js';
import { clearAuthSessionIfCurrent, getAuthSession, isCurrentAuthSession, persistAuthSession, type AuthSession } from './authSession.js';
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

type RouteClient = TRPCClient<AppRouter>['routes'];
type MutationInput<K extends keyof RouteClient> = RouteClient[K] extends { mutate: (value: infer I) => unknown } ? I : never;

async function routeRpc<T>(
  schema: z.ZodType<T>, options: ApiRequestOptions, call: (routes: RouteClient) => Promise<T>,
  message = ZOD_RESPONSE_ERROR_MESSAGE,
) {
  return parseContract(schema, await requestRpc(options, client => call(client.routes)), message);
}

const invalidReceipt = '无法确认写入结果，请重新读取并核对';

async function routeWrite<T extends { result: BatchResult }>(
  ids: number[], schema: z.ZodType<T>, options: ApiRequestOptions, call: (routes: RouteClient) => Promise<T>,
) {
  const receipt = await routeRpc(schema, options, call, invalidReceipt);
  try {
    parseBatchResult(ids, receipt.result);
  } catch {
    throw new Error(invalidReceipt);
  }
  return receipt;
}

/** 创建账号或令牌时都只提交一次。断线时无法判断上游是否已创建模型 Key。 */
function createTokenResource(url: string, data: Record<string, unknown>, options: ApiRequestOptions) {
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
  onEvent: (event: string, data: string) => void | boolean,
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
    if (data !== null) return onEvent(event, data);
  };

  try {
    while (true) {
      const { done, value } = await reader.read();
      buffer = (buffer + decoder.decode(value, { stream: !done })).replace(/\r\n/g, "\n");
      const frames = buffer.split("\n\n");
      buffer = frames.pop() ?? "";
      for (const frame of frames) if (dispatch(frame) === true) return;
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

// 浏览器 EventSource 不能带管理鉴权头。沿用同一 fetch、会话和正文取消边界，按 tRPC SSE 帧读取。
const watchTask = createTaskWatcher(async (input, session, signal, receive) => {
  const params = input satisfies Parameters<TRPCClient<AppRouter>['tasks']['watch']['subscribe']>[0];
  const response = await fetchApiResponse('/api/trpc/tasks.watch?input=' + encodeURIComponent(JSON.stringify(params)), {
    method: 'GET', signal, cache: 'no-store', headers: { Accept: 'text/event-stream' },
  });
  if (!response.ok || response.headers.get('content-type')?.split(';')[0].trim() !== 'text/event-stream') {
    void response.body?.cancel().catch(() => {});
    if (response.status >= 500) throw new Error();
    throw new TaskUnverifiedError();
  }
  await readSse(response, session, signal, receive, '任务事件不完整');
});

// 正常连接只接收事件。断流后只核实当前会话，绝不重新发起授权、回填或确认。
async function watchOAuthSession(sessionId: string, options: ApiRequestOptions & {
  onPrepared?: (snapshot: Extract<OAuthSessionSnapshot, { status: 'prepared' }>) => void;
} = {}): Promise<OAuthSessionSnapshot> {
  const auth = getAuthSession();
  const signal = options.signal ? AbortSignal.any([options.signal, auth.signal]) : auth.signal;
  const invalid = oauthSessionNotFoundMessage;
  if (!oauthSessionIdSchema.safeParse(sessionId).success) throw new Error(invalid);
  let afterRevision = 0;
  const check = () => {
    if (signal.aborted || !isCurrentAuthSession(auth)) throw new DOMException('请求已取消', 'AbortError');
  };
  // prepared 仍有截止时间。提醒表单可以保存后继续等确认或到期，回填和断线核实走同一条路径。
  const receive = (next: OAuthSessionSnapshot) => {
    check();
    if (next.sessionId !== sessionId || next.revision < afterRevision) return;
    if (next.revision === afterRevision && next.status !== 'error') return;
    afterRevision = next.revision;
    if (next.status === 'pending') return;
    if (next.status === 'prepared' && options.onPrepared) {
      options.onPrepared(next);
      return;
    }
    return next;
  };
  const delays = [500, 1500, 3000];
  for (let attempt = 0; ; attempt++) {
    check();
    const input = { sessionId, afterRevision } satisfies Parameters<TRPCClient<AppRouter>['oauth']['watch']['subscribe']>[0];
    const idle = new AbortController();
    const streamSignal = AbortSignal.any([signal, idle.signal]);
    let timeout: ReturnType<typeof setTimeout>;
    const heartbeat = () => {
      clearTimeout(timeout);
      timeout = setTimeout(() => idle.abort(), 45_000);
    };
    let result: OAuthSessionSnapshot | undefined;
    let missing = false;
    heartbeat();
    try {
      const response = await fetchApiResponse('/api/trpc/oauth.watch?input=' + encodeURIComponent(JSON.stringify(input)), {
        method: 'GET', signal: streamSignal, cache: 'no-store', redirect: 'error', headers: { Accept: 'text/event-stream' },
      });
      if (!response.headers.get('content-type')?.startsWith('text/event-stream')) {
        await response.body?.cancel();
        throw new Error();
      }
      await readSse(response, auth, streamSignal, (event, data) => {
        heartbeat();
        if (event === 'connected' || event === 'ping') return false;
        if (event === 'return') return true;
        if (event === 'serialized-error') {
          if ([401, 403].includes(JSON.parse(data)?.data?.httpStatus)) clearAuthSessionIfCurrent(auth);
          return true;
        }
        if (event !== 'message') return true;
        const parsed = oauthSessionEventSchema.safeParse(JSON.parse(data));
        if (!parsed.success) return true;
        if (parsed.data.type === 'not_found') { missing = true; return true; }
        result = receive(parsed.data.session);
        return result !== undefined;
      }, invalid);
    } catch {
      check();
    } finally {
      clearTimeout(timeout!);
      idle.abort();
    }
    check();
    if (missing) throw new Error(invalid);
    if (result) return result;
    if (attempt >= delays.length) throw new Error('无法确认授权结果，请先刷新连接列表核对');
    await reconnectDelay(delays[attempt], signal);
    check();
    try {
      const current = await adminRequest('getOAuthSession', { params: { sessionId } }, { signal });
      check();
      const terminal = receive(current);
      if (terminal) return terminal;
    } catch (error) {
      check();
      if (error instanceof ApiError && error.status === 404) throw new Error(invalid);
      if (error instanceof ApiError && error.status < 500) throw error;
    }
  }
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

export type OAuthProvidersResponse = AdminResponse<'listOAuthProviders'>;
export type OAuthRouteUnitStrategy = 'round_robin' | 'stick_until_unavailable';
export type OAuthStartResponse = AdminResponse<'startOAuthSession'>;
export type OAuthSessionInfo = OAuthSessionSnapshot;
export type OAuthConnectionsResponse = AdminResponse<'listOAuthConnections'>;
export type OAuthConnectionInfo = OAuthConnectionsResponse['items'][number];
type OAuthInput<K extends keyof typeof oauthCommands> = Parameters<TRPCClient<AppRouter>['oauth'][K]['mutate']>[0];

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

type AccountRpc = TRPCClient<AppRouter>['accounts'];
type AccountInput<K extends Exclude<keyof AccountRpc, 'models'>> = Parameters<AccountRpc[K]['mutate']>[0];
const adminOperations = { ...siteOperations, ...accountOperations, ...oauthOperations };
type AdminOperation = Exclude<keyof typeof adminOperations, 'streamSiteProbe' | 'deleteOAuthConnection'>;
type SiteBody<K extends 'createSite' | 'patchSite' | 'probeSite' | 'streamSiteProbe'> = AdminHttpOperations[K]['input']['body'];
type AdminResponse<K extends AdminOperation> = AdminHttpOperations[K]['responses'][keyof AdminHttpOperations[K]['responses'] & (200 | 201)];
type SiteBatchAction = Parameters<TRPCClient<AppRouter>['sites']['batch']['mutate']>[0]['action'];
export type SiteCheckinPreset = AdminResponse<'listCheckinPresets'>[number];

async function adminRequest<K extends AdminOperation>(
  name: K, input: AdminHttpOperations[K]['input'], options: ApiRequestOptions,
): Promise<AdminResponse<K>> {
  const { path, method } = adminOperations[name];
  const url = ('params' in input ? Object.entries(input.params).reduce<string>(
    (current, [key, value]) => current.replace('{' + key + '}', encodeURIComponent(String(value))), path,
  ) : path) + ('query' in input ? buildQueryString(input.query) : '');
  return withApiResponse(url, {
    ...options, method, cache: 'no-store', redirect: 'error',
    ...('body' in input && { body: JSON.stringify(input.body) }),
  }, async response => {
    if (!response.ok) throw await responseError(response);
    const status = ['createSite', 'createAccount', 'startOAuthSession', 'startOAuthRebind'].includes(name) ? 201 : 200;
    if (response.status !== status) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    const parsed = adminAccountSchemas[name].response.safeParse(await response.json());
    if (!parsed.success || ('params' in input && 'sessionId' in input.params && (!('sessionId' in parsed.data) || parsed.data.sessionId !== input.params.sessionId))
      || ('params' in input && 'provider' in input.params && (!('provider' in parsed.data) || parsed.data.provider !== input.params.provider))
      || ('params' in input && 'id' in input.params && (('id' in parsed.data && parsed.data.id !== input.params.id)
      || ('accountId' in parsed.data && parsed.data.accountId !== input.params.id)))) {
      throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    }
    // operationId 同时索引生成类型和共享的运行时 schema。
    return parsed.data as AdminResponse<K>;
  });
}

async function batchOutcomes(ids: number[], send: (chunk: number[]) => Promise<unknown>, options: ApiRequestOptions) {
  const outcomes: BatchOutcome[] = [];
  try {
    for await (const result of runIdBatches(ids, send, options.signal ?? undefined)) outcomes.push(...result.items);
  } catch (error) {
    if (options.signal?.aborted) throw error;
    if (!outcomes.length) {
      if (error instanceof ApiError || (error instanceof Error && error.name === 'AbortError')) throw error;
      throw new Error('服务端未确认完成');
    }
    for (const id of [...new Set(ids)].slice(outcomes.length)) {
      outcomes.push({ id, write: 'failed', reason: '服务端未确认完成', sync: 'notRequired' });
    }
  }
  return outcomes;
}

async function siteModels(id: number, options: ApiRequestOptions, call: (client: TRPCClient<AppRouter>) => Promise<unknown>) {
  const models = parseContract(siteModelsSchema, await requestRpc(options, call), ZOD_RESPONSE_ERROR_MESSAGE);
  if (models.siteId !== id) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
  return models;
}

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

export async function readAccounts(refresh = false, options: ApiRequestOptions = {}): Promise<ManagementAccountsResponse> {
  const { accounts, generatedAt } = await api.listAccounts({ refresh: refresh || undefined }, options);
  return { generatedAt, accounts: accounts.map(({ balanceUsd, balanceUsedUsd, ...account }) =>
    ({ ...account, balance: balanceUsd, balanceUsed: balanceUsedUsd })) };
}

export async function readSiteAccounts(refresh: boolean, options: ApiRequestOptions) {
  const page = await readAccounts(refresh, options);
  if (!page.accounts.some(({ site, balance }) => balance != null && resolveOfficialBalanceProvider(site.platform, site.url))) return page;
  const data = await requestRpc(options, client => client.accounts.balanceConversions.query({ generatedAt: page.generatedAt }));
  const conversions = parseContract(balanceConversionsSchema, data, ZOD_RESPONSE_ERROR_MESSAGE);
  const byId = new Map(conversions.map(row => [row.id, row]));
  for (const account of page.accounts) {
    const entry = byId.get(account.id);
    if (entry && entry.identityRevision === account.identityRevision) account.balanceConversion = entry.conversion;
  }
  return page;
}

export const api = {
  // Sites
  listSites: (options: ApiRequestOptions = {}) => adminRequest('listSites', { query: {} }, options),
  getSite: (id: number, options: ApiRequestOptions = {}) => adminRequest('getSite', { params: { id } }, options),
  listCheckinPresets: (signal?: AbortSignal) => adminRequest('listCheckinPresets', { query: {} }, { signal }),
  detectSiteCheckin: (id: number, options: ApiRequestOptions = {}) => adminRequest('detectSiteCheckin', { params: { id } }, options),
  detectSite: (url: string, options: ApiRequestOptions = {}) => adminRequest('detectSite', { body: { url } }, options),
  createSite: async (body: SiteBody<'createSite'>, options: ApiRequestOptions = {}) => {
    try {
      return await adminRequest('createSite', { body }, options);
    } catch (error) {
      if (error instanceof ApiError && error.status < 500 && error.status !== 408) throw error;
      if (error instanceof Error && error.name === 'AbortError') throw error;
      throw new Error('无法确认站点是否已创建，请先刷新站点列表核对');
    }
  },
  patchSite: (id: number, body: SiteBody<'patchSite'>, options: ApiRequestOptions = {}) =>
    adminRequest('patchSite', { params: { id }, body }, options),
  probeSite: (id: number, body: SiteBody<'probeSite'>, options: ApiRequestOptions = {}) =>
    adminRequest('probeSite', { params: { id }, body }, {
      ...options, timeoutMs: options.timeoutMs ?? (body.scope === 'all' ? 120_000 : 30_000),
    }).then(result => readProbeResult(result, body.scope)).catch(throwProbeError),
  streamSiteProbe: async (
    id: number,
    body: SiteBody<'streamSiteProbe'>,
    onProgress: (tested: number, total: number, detail?: SiteProbeDetail) => void,
    { signal }: ApiRequestOptions = {},
  ) => {
    const session = getAuthSession();
    const stream = siteProbeStream(body.scope, onProgress);
    const operation = siteOperations.streamSiteProbe;
    try {
      const response = await fetchApiResponse(operation.path.replace('{id}', String(id)), {
        method: operation.method, body: JSON.stringify(body), redirect: 'error',
        headers: { Accept: 'text/event-stream' }, signal, timeoutMs: 0, cache: 'no-store',
      });
      if (response.ok && response.headers.get('content-type')?.split(';')[0].trim() !== 'text/event-stream') {
        await response.body?.cancel();
        throw new Error(probeMessage());
      }
      await readSse(response, session, signal ?? undefined, stream.accept, probeMessage());
      return stream.finish();
    } catch (error) {
      throwProbeError(error);
    }
  },

  sites: {
    remove: async (id: number, options: ApiRequestOptions = {}) => {
      const response = await requestRpc(options, client => client.sites.remove.mutate({ id }));
      const item = parseContract(batchOutcomeSchema, response, ZOD_RESPONSE_ERROR_MESSAGE);
      if (item.id !== id || item.write === 'failed') throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
      if (item.sync === 'failed') throw new ApiError(500, item.syncReason, { committed: true });
      return item;
    },
    batch: async (ids: number[], action: SiteBatchAction, options: ApiRequestOptions = {}) => {
      const send = (chunk: number[]) => requestRpc(options, client =>
        client.sites.batch.mutate({ ids: chunk, action, scope: 'ordinary' }));
      return batchOutcomes(ids, send, options);
    },
    disabledModels: (id: number, options: ApiRequestOptions = {}) =>
      siteModels(id, options, client => client.sites.disabledModels.query({ id })),
    availableModels: (id: number, options: ApiRequestOptions = {}) =>
      siteModels(id, options, client => client.sites.availableModels.query({ id })),
    replaceDisabledModels: (siteId: number, models: string[], options: ApiRequestOptions = {}, scope: 'ordinary' | 'all' = 'all') =>
      siteModels(siteId, options, client => client.sites.replaceDisabledModels.mutate({ siteId, models, scope })),
  },

  createManagementDownstreamKey: (data: Record<string, unknown>, options: ApiRequestOptions = {}) => request('/api/downstream-keys?view=management', { ...options, method: 'POST', body: JSON.stringify(data) }),
  updateManagementDownstreamKey: (id: number, data: Record<string, unknown>, options: ApiRequestOptions = {}) => request(`/api/downstream-keys/${id}?view=management`, { ...options, method: 'PUT', body: JSON.stringify(data) }),
  reassignAccountToken: (id: number, data: { accountId: number; token: string; expectedRevision: number; targetIdentityRevision: number; operationKey: string }, options: ApiRequestOptions = {}) => request<{ committed: true; resourceId: number; revision: number }>(`/api/account-tokens/${id}/reassign`, { ...options, method: "POST", body: JSON.stringify(data) }),
  // Accounts
  listAccounts: (query: AdminHttpOperations['listAccounts']['input']['query'] = {}, options: ApiRequestOptions = {}) =>
    adminRequest('listAccounts', { query }, options),
  verifyAccount: (body: AdminHttpOperations['verifyAccount']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('verifyAccount', { body }, options),
  createAccount: async (body: AdminHttpOperations['createAccount']['input']['body'], options: ApiRequestOptions = {}) => {
    try {
      return await adminRequest('createAccount', { body }, options);
    } catch (error) {
      if (error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 408) throw error;
      throw new Error(body.creationId ? '可能已创建，请先到 OpenRouter 核对，勿重复提交' : '服务端未确认完成，请先刷新连接列表核对');
    }
  },
  replaceAccountSession: (id: number, body: AdminHttpOperations['replaceAccountSession']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('replaceAccountSession', { params: { id }, body }, options),
  loginManagementAccount: async (input: AccountInput<'login'>, options: ApiRequestOptions = {}) =>
    parseContract(loginResultSchema, await requestRpc(options, client => client.accounts.login.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  updateManagementAccount: async (id: number, data: Omit<AccountInput<'edit'>, 'id'>, options: ApiRequestOptions = {}) => {
    const result = parseContract(editResultSchema, await requestRpc(options, client => client.accounts.edit.mutate({ ...data, id })), ZOD_RESPONSE_ERROR_MESSAGE);
    if (result.id !== id) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    return result;
  },
  refreshAccountCoverage: async (id: number, expectedRevision: number, options: ApiRequestOptions = {}) =>
    parseContract(coverageResultSchema, await requestRpc({ timeoutMs: 120_000, ...options },
      client => client.accounts.refreshCoverage.mutate({ id, expectedRevision })), ZOD_RESPONSE_ERROR_MESSAGE),
  changeAccountIdentity: async (id: number, data: Omit<AccountInput<'changeIdentity'>, 'id'>, options: ApiRequestOptions = {}) => {
    const result = parseContract(identityResultSchema, await requestRpc(options,
      client => client.accounts.changeIdentity.mutate({ ...data, id })), ZOD_RESPONSE_ERROR_MESSAGE);
    if (result.resourceId !== id) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    return result;
  },
  batchUpdateAccounts: async ({ ids, action }: AccountInput<'batch'>, options: ApiRequestOptions = {}) => {
    const items = !ids.length ? [] : await batchOutcomes(ids, chunk => requestRpc(options, client => client.accounts.batch.mutate({ ids: chunk, action })), options);
    return {
      successIds: items.filter(row => row.write !== 'failed').map(row => row.id),
      failedItems: items.flatMap(row => row.write === 'failed' ? [{ id: row.id, message: row.reason }] : []),
      syncFailures: items.flatMap(row => row.sync === 'failed' ? [{ id: row.id, message: row.syncReason }] : []),
    };
  },
  refreshBalance: async (id: number, options: ApiRequestOptions = {}) =>
    parseContract(balanceResultSchema, await requestRpc(options, client => client.accounts.refreshBalance.mutate({ id })), ZOD_RESPONSE_ERROR_MESSAGE),
  getManagementAccountModels: async (id: number, options: ApiRequestOptions = {}) =>
    parseContract(accountModelsSchema, await requestRpc(options, client => client.accounts.models.query({ id })), ZOD_RESPONSE_ERROR_MESSAGE),
  addAccountAvailableModels: async (id: number, models: string[], options: ApiRequestOptions = {}) =>
    parseContract(accountIdSchema, await requestRpc(options, client => client.accounts.addModels.mutate({ id, models })), ZOD_RESPONSE_ERROR_MESSAGE),
  removeAccountManualModels: async (id: number, models: string[], options: ApiRequestOptions = {}) =>
    parseContract(accountIdSchema, await requestRpc(options, client => client.accounts.removeModels.mutate({ id, models })), ZOD_RESPONSE_ERROR_MESSAGE),
  refreshAccountHealth: async (input: AccountInput<'refreshHealth'> = {}, options: ApiRequestOptions = {}) =>
    parseContract(healthResultSchema, await requestRpc({ timeoutMs: input.wait ? 150_000 : 30_000, ...options },
      client => client.accounts.refreshHealth.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),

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
    createTokenResource('/api/account-tokens', data, requestOptions),
  addManagementAccountToken: (data: Record<string, unknown>, options: ApiRequestOptions = {}): Promise<ManagementTokenReceipt | UnconfirmedPanelTokenReceipt> =>
    createTokenResource('/api/account-tokens?view=management', data, options),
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

  routes: {
    defaults: (options: ApiRequestOptions = {}) => routeRpc(routeDefaultsSchema, options, rpc => rpc.defaults.query()),
    list: (options: ApiRequestOptions = {}) => routeRpc(routing.routesSchema, options, rpc => rpc.list.query()),
    summary: (options: ApiRequestOptions = {}) => routeRpc(routing.routeSummariesSchema, options, rpc => rpc.summary.query()),
    choices: (options: ApiRequestOptions = {}) => routeRpc(routing.routeChoicesSchema, options, rpc => rpc.choices.query()),
    channels: (id: number, options: ApiRequestOptions = {}) =>
      routeRpc(routing.channelsSchema, options, rpc => rpc.channels.query(id)),
    matchModels: (pattern: string, options: ApiRequestOptions = {}) =>
      routeRpc(routing.matchesSchema, options, rpc => rpc.matchModels.mutate(pattern)),
    preview: (input: MutationInput<'preview'>, options: ApiRequestOptions = {}) =>
      routeRpc(routing.previewResultSchema, options, rpc => rpc.preview.mutate(input)),
    decisions: (input: MutationInput<'decisions'>, options: ApiRequestOptions = {}) =>
      routeRpc(routing.decisionsSchema, options, rpc => rpc.decisions.mutate(input)),
    refreshDecisions: (options: ApiRequestOptions = {}) =>
      routeRpc(routing.routeTaskSchema, options, rpc => rpc.refreshDecisions.mutate({})),
    refreshAndRebuild: (options: ApiRequestOptions = {}) =>
      routeRpc(routing.routeTaskSchema, options, rpc => rpc.refreshAndRebuild.mutate({})),
    rebuild: (options: ApiRequestOptions = {}) =>
      routeRpc(routing.rebuildSchema, { timeoutMs: 150_000, ...options }, rpc => rpc.rebuild.mutate({})),
    clearCooldown: (id: number, options: ApiRequestOptions = {}) =>
      routeRpc(routing.cooldownSchema, options, rpc => rpc.clearCooldown.mutate(id)),
    copy: (id: number, options: ApiRequestOptions = {}) =>
      routeRpc(routing.copiedRouteSchema, options, rpc => rpc.copy.mutate(id)),
    create: (input: MutationInput<'create'>, options: ApiRequestOptions = {}) =>
      routeRpc(routing.createdRouteSchema, options, rpc => rpc.create.mutate(input), '服务器未返回已保存的资源 ID'),
    update: (input: MutationInput<'update'>, options: ApiRequestOptions = {}) =>
      routeWrite([input.id], routing.updatedRouteSchema, options, rpc => rpc.update.mutate(input)),
    remove: (input: MutationInput<'remove'>, options: ApiRequestOptions = {}) =>
      routeWrite([input.id], routing.routeReceiptSchema, options, rpc => rpc.remove.mutate(input)),
    setEnabled: (input: MutationInput<'setEnabled'>, options: ApiRequestOptions = {}) =>
      routeWrite(input.ids, routing.routeReceiptSchema, options, rpc => rpc.setEnabled.mutate(input)),
    createChannels: (input: MutationInput<'createChannels'>, options: ApiRequestOptions = {}) =>
      routeWrite(input.channels.map(item => item.id), routing.createdChannelsSchema, options, rpc => rpc.createChannels.mutate(input)),
    updateChannels: (input: MutationInput<'updateChannels'>, options: ApiRequestOptions = {}) =>
      routeWrite(input.updates.map(item => item.id), routing.routeReceiptSchema, options, rpc => rpc.updateChannels.mutate(input)),
    removeChannel: (input: MutationInput<'removeChannel'>, options: ApiRequestOptions = {}) =>
      routeWrite([input.id], routing.routeReceiptSchema, options, rpc => rpc.removeChannel.mutate(input)),
    retrySync: async (ids: number[], options: ApiRequestOptions = {}) =>
      parseBatchResult(ids, await routeRpc(routing.retrySyncSchema, options, rpc => rpc.retrySync.mutate({ ids }), invalidReceipt)),
  },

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
      adminRequest('listSites', { query: {} }, requestOptions),
    ]);
    return {
      generatedAt: new Date().toISOString(),
      distribution: Array.isArray(distribution?.distribution)
        ? distribution.distribution
        : [],
      trend: Array.isArray(trend?.trend) ? trend.trend : [],
      sites,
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
  listOAuthProviders: (options: ApiRequestOptions = {}) => adminRequest('listOAuthProviders', { query: {} }, options),
  startOAuthSession: (provider: string, body: AdminHttpOperations['startOAuthSession']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('startOAuthSession', { params: { provider }, body }, options),
  prepareOAuthIdentity: async (input: OAuthInput<'prepareIdentity'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.prepareIdentity.output, await requestRpc(options, client => client.oauth.prepareIdentity.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  commitOAuthIdentity: async (sessionId: string, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.confirmIdentity.output, await requestRpc(options, client => client.oauth.confirmIdentity.mutate({ sessionId })), ZOD_RESPONSE_ERROR_MESSAGE),
  getOAuthSession: (sessionId: string, options: ApiRequestOptions = {}) =>
    adminRequest('getOAuthSession', { params: { sessionId } }, options),
  watchOAuthSession,
  submitOAuthCallback: (sessionId: string, callbackUrl: string, options: ApiRequestOptions = {}) =>
    adminRequest('submitOAuthCallback', { params: { sessionId }, body: { callbackUrl } }, options),
  listOAuthConnections: (query: AdminHttpOperations['listOAuthConnections']['input']['query'] = {}, options: ApiRequestOptions = {}) =>
    adminRequest('listOAuthConnections', { query }, options),
  refreshOAuthConnectionQuotaBatch: async (accountIds: number[], options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.refreshQuota.output, await requestRpc({ timeoutMs: 120_000, ...options },
      client => client.oauth.refreshQuota.mutate({ accountIds })), ZOD_RESPONSE_ERROR_MESSAGE),
  updateOAuthConnectionProxy: async (accountId: number, data: Omit<OAuthInput<'updateProxy'>, 'accountId'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.updateProxy.output, await requestRpc(options,
      client => client.oauth.updateProxy.mutate({ accountId, ...data })), ZOD_RESPONSE_ERROR_MESSAGE),
  startOAuthRebind: (accountId: number, body: AdminHttpOperations['startOAuthRebind']['input']['body'], options: ApiRequestOptions = {}) =>
    adminRequest('startOAuthRebind', { params: { accountId }, body }, options),
  deleteOAuthConnection: (accountId: number, expectedIdentityRevision: number, options: ApiRequestOptions = {}) => {
    const { path, method } = oauthOperations.deleteOAuthConnection;
    const body: AdminHttpOperations['deleteOAuthConnection']['input']['body'] = { expectedIdentityRevision };
    return withApiResponse(path.replace('{accountId}', String(accountId)), {
      ...options, method, redirect: 'error', body: JSON.stringify(body),
    }, async response => {
      if (!response.ok) {
        const error = await responseError(response);
        const detail = error.payload;
        // 只有 OAuth 写前限流器的完整回执能证明没有执行删除，代理返回的普通 429 不算。
        if (error.status === 429 && isRecord(detail) && Object.keys(detail).length === 1 &&
          detail.error === '请求过于频繁，请稍后再试') {
          const delay = response.headers.get('Retry-After');
          if (delay && /^[1-9]\d*$/.test(delay) && Number(delay) <= 60) {
            return { status: 'rateLimited', seconds: Number(delay) } as const;
          }
        }
        if (error.status === 500 && isRecord(detail) && detail.code === 'OAUTH_DELETED_ROUTE_REBUILD_FAILED'
          && typeof detail.message === 'string') {
          return { status: 'syncFailed' } as const;
        }
        throw error;
      }
      if (response.status !== 204 || await response.text()) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
      return { status: 'deleted' } as const;
    });
  },
  importOAuthConnections: async (input: OAuthInput<'import'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.import.output, await requestRpc({ timeoutMs: 120_000, ...options },
      client => client.oauth.import.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  createOAuthRouteUnit: async (input: OAuthInput<'createUnit'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.createUnit.output, await requestRpc(options, client => client.oauth.createUnit.mutate(input)), ZOD_RESPONSE_ERROR_MESSAGE),
  updateOAuthRouteUnit: async (routeUnitId: number, data: Omit<OAuthInput<'updateUnit'>, 'routeUnitId'>, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.updateUnit.output, await requestRpc(options,
      client => client.oauth.updateUnit.mutate({ routeUnitId, ...data })), ZOD_RESPONSE_ERROR_MESSAGE),
  deleteOAuthRouteUnit: async (routeUnitId: number, options: ApiRequestOptions = {}) =>
    parseContract(oauthCommands.deleteUnit.output, await requestRpc(options, client => client.oauth.deleteUnit.mutate({ routeUnitId })), ZOD_RESPONSE_ERROR_MESSAGE),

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
  watchTask,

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
