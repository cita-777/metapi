import type { ServerResponse } from 'node:http';
import type { ProxyTransport, StreamEndReason } from '../../shared/proxyLogMeta.js';
import { ProxyDispatchTrace } from './proxyDispatchTrace.js';
import type { ProxySourceSnapshot } from '../services/proxySourceSnapshot.js';
import { getResponseHeader } from '../shared/headers.js';
import { getCurrentRequestLifecycle } from './logicalRequestLifecycle.js';
import { formatUtcSqlDateTime } from '../services/localTimeService.js';
import { composeProxyLogMessage } from '../services/proxyLogMessage.js';
import { insertProxyLog } from '../services/proxyLogStore.js';
import { estimateProxyCost, type ProxyBillingDetails } from '../services/modelPricingService.js';
import { resolveProxyLogBilling } from '../services/proxyBilling.js';
import { resolveProxyUsageWithSelfLogFallback, type ProxyUsageFallbackResult } from '../services/proxyUsageFallbackService.js';
import type { parseProxyUsage } from '../services/proxyUsageParser.js';
import { usageIncludingCache } from '../transformers/shared/normalized.js';
import type { DownstreamClientContext } from './downstreamClientContext.js';

export type SurfaceProxyLog = {
  dispatchTrace?: ProxyDispatchTrace;
  downstreamTransport?: ProxyTransport;
  downstreamResponse?: Pick<ServerResponse, 'headersSent' | 'getHeader'>;
  warningScope: string;
  selected: {
    sourceSnapshot?: ProxySourceSnapshot;
    channel: { routeId: number | null; id: number | null };
    account: { id: number | null };
  };
  modelRequested: string;
  modelActual: string | null;
  status: string;
  httpStatus: number;
  isStream?: boolean | null;
  firstByteLatencyMs?: number | null;
  attemptTimedOut?: boolean;
  unconfirmedStream?: string;
  latencyMs: number;
  errorMessage: string | null;
  retryCount: number;
  downstreamPath: string;
  promptTokens?: number | null;
  completionTokens?: number | null;
  totalTokens?: number | null;
  estimatedCost?: number;
  billingDetails?: unknown;
  upstreamPath?: string | null;
  usageSource?: 'upstream' | 'self-log' | 'unknown' | null;
  clientContext?: DownstreamClientContext | null;
  downstreamApiKeyId?: number | null;
};

export async function writeSurfaceProxyLog(input: SurfaceProxyLog): Promise<void> {
  try {
    const lifecycle = getCurrentRequestLifecycle();
    if (lifecycle?.admitted === false) return;
    const termination = lifecycle?.cause;
    const stopped = termination === 'client_abort' || termination === 'timeout';
    const sourceSnapshot = input.selected.sourceSnapshot;
    const createdAt = formatUtcSqlDateTime(new Date());
    // HTTP 已正常结束但本地跳过了可能的终止帧。已有的空值在日志查询中表示未知。
    const unconfirmed = input.status === 'success' && !stopped && input.unconfirmedStream;
    const terminationReason: StreamEndReason | null = stopped ? termination
      : input.attemptTimedOut ? 'timeout' : unconfirmed ? null : input.status === 'success' ? 'completed' : 'upstream_error';
    const trace = input.dispatchTrace ?? lifecycle?.websocketTrace ?? new ProxyDispatchTrace();
    // isStream 表示请求意图。仅预设 SSE 响应头时仍可能在开始输出前改为 JSON 错误。
    const response = input.downstreamResponse;
    const sseStarted = response?.headersSent && String(response.getHeader('content-type')).toLowerCase().startsWith('text/event-stream');
    const transport = lifecycle?.websocketTrace ? 'websocket' : input.downstreamTransport ?? (sseStarted ? 'sse' : 'http');
    const failedBeforeStream = transport === 'http' && terminationReason !== 'completed';
    const normalizedErrorMessage = composeProxyLogMessage({
      protocol: trace.take(input.downstreamPath, transport, failedBeforeStream ? null : terminationReason),
      clientKind: input.clientContext?.clientKind && input.clientContext.clientKind !== 'generic'
        ? input.clientContext.clientKind
        : null,
      sessionId: input.clientContext?.sessionId || null,
      traceHint: input.clientContext?.traceHint || null,
      downstreamPath: input.downstreamPath,
      upstreamPath: input.upstreamPath || null,
      usageSource: input.usageSource || null,
      errorMessage: unconfirmed
        ? unconfirmed + '，未确认流结束，' + (input.usageSource === 'unknown' ? '用量未知' : '仅结算已知用量')
        : input.errorMessage,
    });
    await insertProxyLog({
      sourceSnapshot: sourceSnapshot ?? null,
      accessTypeSnapshot: sourceSnapshot ? (sourceSnapshot.credentialType === 'oauth' ? 'oauth' : 'account') : null,
      terminationReason,
      routeId: input.selected.channel.routeId,
      channelId: input.selected.channel.id,
      accountId: input.selected.account.id,
      ...(input.downstreamApiKeyId !== undefined ? { downstreamApiKeyId: input.downstreamApiKeyId } : {}),
      modelRequested: input.modelRequested,
      modelActual: input.modelActual,
      status: stopped && input.status === 'success' ? 'failed' : input.status,
      httpStatus: input.httpStatus,
      isStream: input.isStream ?? null,
      firstByteLatencyMs: input.firstByteLatencyMs ?? null,
      latencyMs: input.latencyMs,
      promptTokens: input.promptTokens ?? null,
      completionTokens: input.completionTokens ?? null,
      totalTokens: input.totalTokens ?? null,
      estimatedCost: input.usageSource === 'unknown' ? null : input.estimatedCost ?? null,
      ...(input.billingDetails !== undefined ? { billingDetails: input.billingDetails } : {}),
      clientFamily: input.clientContext?.clientKind || null,
      clientAppId: input.clientContext?.clientAppId || null,
      clientAppName: input.clientContext?.clientAppName || null,
      clientConfidence: input.clientContext?.clientConfidence || null,
      errorMessage: normalizedErrorMessage,
      retryCount: input.retryCount,
      createdAt,
    });
  } catch (error) {
    console.warn(`[proxy/${input.warningScope}] failed to write proxy log`, error);
  }
}

type ParsedUsage = ReturnType<typeof parseProxyUsage>;
type TokenCounts = Pick<ParsedUsage, 'promptTokens' | 'completionTokens' | 'totalTokens'>;
export const ZERO_PROXY_TOKENS: Readonly<TokenCounts> = { promptTokens: 0, completionTokens: 0, totalTokens: 0 };

export type NoChannelProxyLog = {
  downstreamTransport?: ProxyTransport;
  warningScope: string;
  modelRequested: string;
  downstreamPath: string;
  errorMessage: string;
  retryCount: number;
  /** 已换过的通道里，有几次没有写日志。 */
  unloggedAttempts?: number;
  requestStartedAtMs: number;
  isStream?: boolean | null;
  clientContext?: DownstreamClientContext | null;
  downstreamApiKeyId?: number | null;
};

/** 请求因无可用通道而失败、之前的尝试也没有留下日志时，补记一条；已有尝试日志则不重复写入。 */
export async function writeNoChannelProxyLog(input: NoChannelProxyLog): Promise<void> {
  if (input.retryCount > (input.unloggedAttempts ?? 0)) return;
  await writeSurfaceProxyLog({
    warningScope: input.warningScope,
    selected: {
      channel: { routeId: null, id: null },
      account: { id: null },
    },
    modelRequested: input.modelRequested,
    modelActual: null,
    status: 'failed',
    httpStatus: 503,
    downstreamTransport: input.downstreamTransport,
    isStream: input.isStream ?? null,
    firstByteLatencyMs: null,
    latencyMs: Math.max(0, Date.now() - input.requestStartedAtMs),
    errorMessage: input.errorMessage,
    retryCount: input.retryCount,
    downstreamPath: input.downstreamPath,
    ...ZERO_PROXY_TOKENS,
    estimatedCost: 0,
    billingDetails: null,
    clientContext: input.clientContext,
    downstreamApiKeyId: input.downstreamApiKeyId ?? null,
  });
}

export async function runProxyBestEffort<T>(scope: string, label: string, operation: () => T | Promise<T>) {
  try {
    return await operation();
  } catch (error) {
    console.warn(`[proxy/${scope}] failed to ${label}`, error);
  }
}

type PricingInput = Parameters<typeof resolveProxyLogBilling>[0];
type FallbackInput = Parameters<typeof resolveProxyUsageWithSelfLogFallback>[0];

type BillingChannel = {
  site: PricingInput['site'] & FallbackInput['site'];
  account: PricingInput['account'] & FallbackInput['account'];
  tokenValue: string;
  tokenName?: string | null;
};

export type UsageResponseContext = {
  parsedUsage: ParsedUsage;
  upstreamUsagePresent: boolean;
  upstreamHeaders: { get(name: string): string | null } | null;
  downstreamEnded?: boolean;
};

type UsageInput = UsageResponseContext & {
  selected: BillingChannel;
  modelName: string;
  requestStartedAtMs: number;
  latencyMs: number;
  isStream?: boolean | null;
};

export function resolveSurfaceUsage(
  input: UsageInput,
): ReturnType<typeof resolveProxyUsageWithSelfLogFallback> {
  const { selected, modelName, parsedUsage, requestStartedAtMs, latencyMs } = input;
  const clientRequestId = input.upstreamHeaders && getResponseHeader(input.upstreamHeaders, 'x-client-request-id');
  return resolveProxyUsageWithSelfLogFallback({
    site: selected.site,
    account: selected.account,
    tokenValue: selected.tokenValue,
    tokenName: selected.tokenName,
    modelName,
    requestStartedAtMs,
    requestEndedAtMs: requestStartedAtMs + latencyMs,
    localLatencyMs: latencyMs,
    upstreamUsagePresent: input.upstreamUsagePresent,
    ...(input.isStream && input.downstreamEnded ? { streamEnded: true } : {}),
    ...(clientRequestId ? { clientRequestId } : {}),
    usage: parsedUsage,
  });
}

// 面板匹配和计价沿用上游口径。写日志时才把单独报告的缓存计入输入，保留各自的计价数量与金额。
export function proxyLogUsage(
  usage: ProxyUsageFallbackResult, parsed: ParsedUsage, billingDetails: ProxyBillingDetails | null,
) {
  const { usageSource, completionTokens } = usage;
  if (usageSource === 'unknown') {
    return { usageSource, promptTokens: null, completionTokens: null, totalTokens: null, billingDetails };
  }
  const meta = usage.selfLogBillingMeta;
  const included = meta?.promptTokensIncludeCache ?? parsed.promptTokensIncludeCache ?? parsed.reportedCache?.includedInPrompt;
  const cacheReadTokens = meta?.cacheReadTokens ?? parsed.reportedCache?.read ?? parsed.cacheReadTokens;
  const cacheCreationTokens = meta?.cacheCreationTokens ?? parsed.reportedCache?.creation ?? parsed.cacheCreationTokens;
  const { promptTokens, totalTokens } = usageIncludingCache({
    promptTokens: usage.promptTokens, completionTokens, totalTokens: usage.totalTokens,
    promptTokensIncludeCache: included, cacheReadTokens, cacheCreationTokens,
  });
  if (promptTokens !== usage.promptTokens && billingDetails) {
    billingDetails = {
      ...billingDetails,
      usage: {
        ...billingDetails.usage, promptTokens, totalTokens, cacheReadTokens, cacheCreationTokens, promptTokensIncludeCache: true,
      },
    };
  }
  return { usageSource, promptTokens, completionTokens, totalTokens, billingDetails };
}

export type AttemptBillingInput =
  | (UsageInput & { surface: 'completions' | 'embeddings' })
  | (Pick<UsageInput, 'selected' | 'modelName'> & { surface: 'images' | 'search' | 'videos' });

export async function resolveAttemptBilling(input: AttemptBillingInput) {
  const { selected, modelName, surface } = input;
  if (surface === 'completions' || surface === 'embeddings') {
    const usage = await resolveSurfaceUsage(input);
    const { estimatedCost, billingDetails } = await resolveProxyLogBilling({
      site: selected.site,
      account: selected.account,
      tokenValue: selected.tokenValue,
      modelName,
      parsedUsage: input.parsedUsage,
      resolvedUsage: usage,
    });
    return {
      ...proxyLogUsage(usage, input.parsedUsage, billingDetails ?? null),
      estimatedCost,
    };
  }
  if (surface === 'search') return { ...ZERO_PROXY_TOKENS, estimatedCost: 0 };

  const estimate = () => estimateProxyCost({
    site: selected.site, account: selected.account, tokenValue: selected.tokenValue, modelName, ...ZERO_PROXY_TOKENS,
  });
  const estimatedCost = surface === 'images'
    ? await runProxyBestEffort(surface, 'estimate proxy cost', estimate) ?? 0
    : await estimate();
  return { ...ZERO_PROXY_TOKENS, estimatedCost };
}
