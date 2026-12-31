import type { FastifyRequest } from 'fastify';
import { reportProxyAllFailed } from '../../services/alertService.js';
import type { ProtocolRouting } from '../../services/downstreamPolicyTypes.js';
import { errorMessage } from '../../shared/errors.js';
import { buildForcedChannelUnavailableMessage, canRetryChannelSelection } from '../channelSelection.js';
import {
  SurfaceEndpointError,
  acquireSurfaceChannelLease,
  buildSurfaceConcurrencyBusyMessage,
  clearSurfaceStickyChannel,
  finalizeRetryAsExecutionFailure,
  finalizeRetryAsUpstreamFailure,
  getSurfaceRequestFailure,
  writeNoChannelProxyLog,
  type NoChannelProxyLog,
  type createSurfaceFailureToolkit,
  type recordSurfaceSuccess,
} from './sharedSurface.js';

export type ConversationFailure = {
  status: number;
  payload: unknown;
  upstreamPath?: string | null;
  reason?: string;
};

type FailureToolkit = ReturnType<typeof createSurfaceFailureToolkit>;
type SelectedChannel = Parameters<typeof recordSurfaceSuccess>[0]['selected'];
type RetryDecision = { retry: boolean; failure: ConversationFailure };

export async function handleUnavailableConversationChannel(input: Omit<NoChannelProxyLog, 'errorMessage'> & {
  forcedChannelId: number | null;
  protocolRouting?: ProtocolRouting;
  previous?: ConversationFailure | null;
}): Promise<ConversationFailure> {
  const { previous, forcedChannelId, protocolRouting, ...log } = input;
  // 换通道耗尽时，沿用实际失败的响应和日志，不能降级为通用的无通道 503。
  if (previous) {
    await reportProxyAllFailed({
      model: log.modelRequested,
      reason: previous.reason ?? `upstream returned HTTP ${previous.status}`,
    });
    return previous;
  }

  const message = buildForcedChannelUnavailableMessage(forcedChannelId, protocolRouting);
  await writeNoChannelProxyLog({ ...log, errorMessage: message });
  await reportProxyAllFailed({
    model: log.modelRequested,
    reason: forcedChannelId ? message : 'No available channels after retries',
  });
  return { status: 503, payload: { error: { message, type: 'server_error' } } };
}

export async function acquireConversationChannelLease(input: {
  selected: SelectedChannel;
  stickySessionKey: string | null;
  requestedModel: string;
  retryCount: number;
  failureToolkit: FailureToolkit;
  previous?: ConversationFailure | null;
}) {
  const { stickySessionKey, selected, requestedModel, retryCount, failureToolkit, previous } = input;
  const result = await acquireSurfaceChannelLease({ stickySessionKey, selected });
  if (result.status !== 'timeout') return result;

  clearSurfaceStickyChannel({ stickySessionKey, selected });
  const message = buildSurfaceConcurrencyBusyMessage(result.scope || 'channel', result.waitMs);
  await failureToolkit.log({
    selected, modelRequested: requestedModel, status: 'failed', httpStatus: 503,
    latencyMs: result.waitMs, errorMessage: message, retryCount,
  });
  // 排队超时没有请求上游。先前上游的错误仍是本次请求最终应返回的错误。
  const failure: ConversationFailure = previous ?? {
    status: 503, payload: { error: { message, type: 'server_error' } }, reason: message,
  };
  return { status: result.status, failure };
}

export async function handleDetectedConversationFailure(input: Parameters<FailureToolkit['handleDetectedFailure']>[0] & {
  failureToolkit: FailureToolkit;
  stickySessionKey: string | null;
  forcedChannelId: number | null;
}): Promise<RetryDecision> {
  const { failureToolkit, stickySessionKey, forcedChannelId, ...attempt } = input;
  clearSurfaceStickyChannel({ stickySessionKey, selected: attempt.selected });
  const outcome = await failureToolkit.handleDetectedFailure(attempt);
  const response = outcome.action === 'retry'
    ? finalizeRetryAsUpstreamFailure(attempt.failure.status, attempt.failure.reason)
    : outcome;
  return {
    retry: outcome.action === 'retry' && canRetryChannelSelection(attempt.retryCount, forcedChannelId),
    failure: { ...response, upstreamPath: attempt.upstreamPath },
  };
}

export async function handleConversationFailure(input: {
  error: unknown;
  request: FastifyRequest;
  selected: SelectedChannel;
  requestedModel: string;
  modelName: string;
  isStream: boolean;
  startTime: number;
  retryCount: number;
  forcedChannelId: number | null;
  failureToolkit: FailureToolkit;
  previous?: ConversationFailure | null;
}): Promise<RetryDecision> {
  const { error, selected, requestedModel, modelName, isStream, retryCount, forcedChannelId, failureToolkit } = input;
  const { isSiteConcurrencyBusy, status, message, upstream, attemptTimedOut } = getSurfaceRequestFailure(error);
  const latencyMs = Date.now() - input.startTime;
  if (isSiteConcurrencyBusy) {
    await failureToolkit.log({
      selected, modelRequested: requestedModel, status: 'failed', httpStatus: status,
      isStream, latencyMs, errorMessage: message, retryCount,
    });
    // 排队失败没有请求上游，保留上一次实际请求的错误。
    return {
      retry: canRetryChannelSelection(retryCount, forcedChannelId),
      failure: input.previous ?? { status, payload: { error: { message, type: 'server_error' } }, reason: message },
    };
  }

  const attempt = { selected, requestedModel, modelName, isStream, latencyMs, retryCount };
  const detail = errorMessage(error, upstream ? 'unknown error' : 'network failure');
  const outcome = upstream
    ? await failureToolkit.handleUpstreamFailure({
      ...attempt, request: input.request, requestStartedAtMs: input.startTime,
      aggregateFailure: error instanceof SurfaceEndpointError ? error.aggregateFailure : undefined,
      status: upstream.status || 502, errText: detail, rawErrText: upstream.rawErrText || detail, attemptTimedOut,
    })
    : await failureToolkit.handleExecutionError({ ...attempt, errorMessage: detail });
  if (outcome.action === 'respond') return { retry: false, failure: outcome };

  const failure = upstream
    ? finalizeRetryAsUpstreamFailure(upstream.status || 502, detail)
    : finalizeRetryAsExecutionFailure(detail);
  return {
    retry: canRetryChannelSelection(retryCount, forcedChannelId),
    failure: upstream?.status ? failure : { ...failure, reason: detail },
  };
}
