import type { FastifyRequest } from 'fastify';
import { errorMessage } from '../../shared/errors.js';
import { canRetryChannelSelection } from '../channelSelection.js';
import {
  SurfaceEndpointError,
  finalizeRetryAsExecutionFailure,
  finalizeRetryAsUpstreamFailure,
  getSurfaceRequestFailure,
  type createSurfaceFailureToolkit,
  type recordSurfaceSuccess,
} from './sharedSurface.js';

export type ConversationFailure = {
  status: number;
  payload: unknown;
  upstreamPath?: string | null;
  reason?: string;
};

export async function handleConversationFailure(input: {
  error: unknown;
  request: FastifyRequest;
  selected: Parameters<typeof recordSurfaceSuccess>[0]['selected'];
  requestedModel: string;
  modelName: string;
  isStream: boolean;
  startTime: number;
  retryCount: number;
  forcedChannelId: number | null;
  failureToolkit: ReturnType<typeof createSurfaceFailureToolkit>;
  previous?: ConversationFailure | null;
}): Promise<{ retry: boolean; failure: ConversationFailure }> {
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
