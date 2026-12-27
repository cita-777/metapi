import type { FastifyReply, FastifyRequest } from 'fastify';
import { errorMessage as getErrorMessage } from '../../shared/errors.js';
import { canRetryChannelSelection } from '../channelSelection.js';
import { recordDownstreamCostUsage } from '../../services/downstreamPolicyService.js';
import { buildSurfaceProxyDebugResponseHeaders } from '../../services/proxyDebugTraceRuntime.js';
import { getRuntimeResponseReader, readRemainingRuntimeText, type RuntimeResponse } from '../executors/types.js';
import { getCurrentRequestLifecycle, markOriginalStream, requestCanRetry, runOutsideLogicalRequest, throwIfRequestTerminated } from '../logicalRequestLifecycle.js';
import { type OriginalResponse, setOriginalResponseHeaders } from '../originalResponse.js';
import { BoundedBytes, createOriginalStreamObserver } from '../originalStreamObserver.js';
import {
  bindSurfaceStickyChannel, clearSurfaceStickyChannel, finalizeRetryAsExecutionFailure, handleSurfaceStreamReadError, recordSurfaceSuccess,
  type createSurfaceFailureToolkit,
} from './sharedSurface.js';
import { createSurfaceDebugFinalizers } from './surfaceRequestContext.js';
import { createSurfaceStreamWriter } from './surfaceStreamWriter.js';

// 终止事件后的取消仍要停止读取和释放租约。只在已确认成功后隔离尾段取消对记账的影响。
export function settleOriginalStream<T>(result: { confirmed: boolean } | undefined, settle: () => T): T {
  return result?.confirmed && getCurrentRequestLifecycle()?.signal.aborted ? runOutsideLogicalRequest(settle) : settle();
}

export async function forwardOriginalStream(
  reply: FastifyReply,
  upstream: RuntimeResponse,
  decision: OriginalResponse,
  onPayload?: (payload: unknown) => void,
  expectedChoices?: number,
) {
  const array = decision.shape === 'array';
  const observer = createOriginalStreamObserver(decision.protocol, array, onPayload, expectedChoices);
  const writer = createSurfaceStreamWriter(reply.raw);
  const reader = getRuntimeResponseReader(upstream);
  let pending: BoundedBytes | undefined = new BoundedBytes();
  let probing = array;
  let started = false;

  const write = async (bytes: Uint8Array) => {
    if (!bytes.byteLength) return;
    throwIfRequestTerminated();
    if (!started) {
      setOriginalResponseHeaders(reply, upstream.status, decision);
      if (!array && decision.protocol !== 'gemini') {
        if (!reply.hasHeader('cache-control')) reply.header('cache-control', 'no-cache, no-transform');
        if (!reply.hasHeader('x-accel-buffering')) reply.header('x-accel-buffering', 'no');
      }
      markOriginalStream(reply);
      reply.hijack();
      for (const [name, value] of Object.entries(reply.getHeaders())) {
        if (value !== undefined && !reply.raw.hasHeader(name)) reply.raw.setHeader(name, value);
      }
      started = true;
    }
    writer.write(bytes);
    await writer.waitForDrain();
  };
  const commit = async () => {
    if (!pending) return;
    const prefix = pending.take();
    pending = undefined;
    await write(prefix);
  };

  try {
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      if (probing && pending) {
        // Content-Type 同为 JSON，实际却是整包对象时交还普通 Gemini 路径。
        const first = value.find(byte => byte !== 32 && byte !== 13 && byte !== 10 && byte !== 9);
        if (first === undefined && pending.append(value)) continue;
        if (first !== 91) {
          const fallback = await readRemainingRuntimeText([pending.take(), value], reader);
          return { ...observer.finish(), started, fallback };
        }
        probing = false;
      }
      observer.push(value);
      if (pending && !observer.ready && pending.append(value)) continue;
      await commit();
      await write(value);
    }
    const result = observer.finish();
    if (!result.empty) await commit();
    if (started) {
      getCurrentRequestLifecycle()?.terminate(result.failure ? 'upstream_error' : 'completed');
      reply.raw.end();
    }
    return { ...result, started, fallback: undefined };
  } catch (error) {
    const result = observer.finish({ interrupted: true });
    if (started && result.confirmed) {
      getCurrentRequestLifecycle()?.terminate('completed');
      if (!reply.raw.destroyed && !reply.raw.writableEnded) reply.raw.end();
      return { ...result, started, fallback: undefined };
    }
    // 首段前的异常原本交回通道循环。若这时已有计量，先让入口结算该尝试再决定是否重试。
    if (!started && result.upstreamUsagePresent && requestCanRetry()) {
      return {
        ...result, failure: getErrorMessage(error, 'upstream stream interrupted'), started, fallback: undefined,
        retryable: true,
      };
    }
    const { errorMessage } = handleSurfaceStreamReadError(error, started);
    if (started) {
      getCurrentRequestLifecycle()?.terminate('upstream_error');
      if (!reply.raw.destroyed) reply.raw.destroy();
    }
    return { ...result, failure: errorMessage, started, fallback: undefined };
  } finally {
    await reader?.cancel().catch(() => undefined);
    reader?.releaseLock();
  }
}

// Chat、Messages 与 Responses 的成功、流内失败和中途取消使用同一个记账出口。
export async function handleOriginalConversationStream(input: {
  request: FastifyRequest;
  reply: FastifyReply;
  upstream: RuntimeResponse;
  decision: OriginalResponse;
  selected: Parameters<typeof recordSurfaceSuccess>[0]['selected'];
  stickySessionKey: string | null;
  requestedModel: string;
  modelName: string;
  startTime: number;
  upstreamPath: string;
  firstByteLatencyMs: number | null;
  retryCount: number;
  forcedChannelId: number | null;
  failureToolkit: ReturnType<typeof createSurfaceFailureToolkit>;
  debugTrace: Parameters<typeof createSurfaceDebugFinalizers>[0];
  expectedChoices?: number;
  onPayload?: (payload: unknown) => void;
  onUnconfirmed?: () => void;
}) {
  const { request, reply, upstream, decision, selected, stickySessionKey, failureToolkit, upstreamPath } = input;
  const result = await forwardOriginalStream(reply, upstream, decision, input.onPayload, input.expectedChoices);
  const { finalizeDebugFailure, finalizeDebugSuccess } = createSurfaceDebugFinalizers(input.debugTrace);
  const headers = buildSurfaceProxyDebugResponseHeaders(upstream);
  const entry = {
    selected, upstreamPath, requestedModel: input.requestedModel, modelName: input.modelName,
    requestStartedAtMs: input.startTime, retryCount: input.retryCount, firstByteLatencyMs: input.firstByteLatencyMs,
    parsedUsage: result.parsedUsage, upstreamUsagePresent: result.upstreamUsagePresent,
    upstreamHeaders: upstream.headers, latencyMs: Date.now() - input.startTime, downstreamEnded: reply.raw.writableEnded,
    recordDownstreamCost: (cost: number) => recordDownstreamCostUsage(request, cost),
  };
  if (result.failure) {
    clearSurfaceStickyChannel({ stickySessionKey, selected });
    await failureToolkit.recordStreamFailure({
      ...entry, errorMessage: result.failure, runtimeFailureStatus: 502, httpStatus: result.started ? upstream.status : 502,
    });
    const interrupted = 'retryable' in result ? finalizeRetryAsExecutionFailure(result.failure) : undefined;
    if (interrupted && canRetryChannelSelection(input.retryCount, input.forcedChannelId)) {
      return { ...interrupted, upstreamPath, reason: result.failure };
    }
    const payload = interrupted?.payload ?? { error: { message: result.failure, type: 'upstream_error' } };
    await finalizeDebugFailure(502, payload, upstreamPath);
    if (!result.started && !reply.sent && !reply.raw.destroyed) await reply.code(502).send(payload);
    return;
  }
  if (result.unconfirmed) input.onUnconfirmed?.();
  await settleOriginalStream(result, () => recordSurfaceSuccess({
    ...entry, isStream: true, logSuccess: failureToolkit.log, unconfirmedStream: result.unconfirmed,
    outcome: { status: 'success', httpStatus: upstream.status, errorMessage: null },
    bestEffortMetrics: { errorLabel: '[proxy] failed to record stream metrics' },
  }));
  await finalizeDebugSuccess(upstream.status, upstreamPath, headers, {
    stream: true, usage: result.parsedUsage, ...(result.unconfirmed && { observation: result.unconfirmed }),
  });
  if (result.confirmed) bindSurfaceStickyChannel({ stickySessionKey, selected });
}
