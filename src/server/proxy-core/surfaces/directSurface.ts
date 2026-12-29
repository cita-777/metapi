import type { FastifyReply, FastifyRequest } from 'fastify';
import type { RequestInit } from 'undici';
import { config } from '../../config.js';
import { getProxyAuthContext, type ProxyResourceOwner } from '../../middleware/auth.js';
import { getProxyUrlFromExtraConfig } from '../../services/accountExtraConfig.js';
import { reportProxyAllFailed, reportTokenExpired } from '../../services/alertService.js';
import { isTokenExpiredError } from '../../services/alertRules.js';
import { ensureModelAllowedForDownstreamKey, getDownstreamRoutingPolicy } from '../../services/downstreamPolicyService.js';
import { formWithModel } from '../../services/multipart.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import { shouldRetryProxyRequest } from '../../services/proxyRetryPolicy.js';
import { hasProxyUsagePayload, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import { errorMessage } from '../../shared/errors.js';
import { asRecord, asTrimmedString, isNonEmptyString, parseJsonSafe } from '../../shared/values.js';
import {
  buildForcedChannelUnavailableMessage, canRetryChannelSelection, getTesterForcedChannelId, selectProxyChannelForAttempt,
} from '../channelSelection.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import { readRuntimeResponseText } from '../executors/types.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta } from '../firstByteTimeout.js';
import { parseUpstreamImageResponse } from '../images/imageGenerationProtocol.js';
import { buildUpstreamUrl } from '../orchestration/upstreamRequest.js';
import { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import { forwardCompletionsStream } from './completionsStream.js';
import { mapVideoTask } from './videoTasks.js';
import { fetchMediaMutation, readDirectError } from './directUpstream.js';
import { recordProxyAttemptFailure, recordProxyAttemptSuccess, writeNoChannelProxyLog, type DirectAttempt } from './sharedSurface.js';

type DirectRequest = {
  requestStartedAtMs: number;
  requestedModel: string;
  body: Record<string, unknown>;
} & (
  | { surface: 'completions' | 'embeddings' }
  | { surface: 'search'; maxResults: number }
  | { surface: 'images'; action: 'generations' | 'edits'; form?: FormData | null }
  | { surface: 'videos'; form: FormData | null; owner: ProxyResourceOwner }
);

export async function handleModelRequest(request: FastifyRequest, reply: FastifyReply, surface: 'completions' | 'embeddings') {
  const body = asRecord(request.body);
  if (!body || !isNonEmptyString(body.model)) {
    return reply.code(400).send({ error: { message: 'model is required', type: 'invalid_request_error' } });
  }
  return handleDirectRequest(request, reply, { surface, body, requestedModel: body.model, requestStartedAtMs: Date.now() });
}

function postDirect(input: DirectRequest, attempt: DirectAttempt) {
  const { selected, modelName, downstreamPath, dispatchTrace } = attempt;
  const form = 'form' in input && input.form;
  const headers: Record<string, string> = { Authorization: `Bearer ${selected.tokenValue}` };
  if (!form) headers['Content-Type'] = 'application/json';
  const body = form ? formWithModel(form, modelName) : JSON.stringify({
    ...input.body, ...(input.surface === 'search' && { max_results: input.maxResults }), model: modelName,
  });
  const proxy = getProxyUrlFromExtraConfig(selected.account.extraConfig);

  const observedFetch = (url: string, init: RequestInit) => fetchWithObservedFirstByte(
    signal => dispatchTrace.fetch(downstreamPath, url, { ...init, signal }),
    { firstByteTimeoutMs: config.proxyFirstByteTimeoutSec * 1000 },
  );

  return runWithSiteApiEndpointPool(selected.site, async ({ baseUrl }) => {
    const url = buildUpstreamUrl(baseUrl, downstreamPath);
    const init = withSiteRecordProxyRequestInit(selected.site, { method: 'POST', headers, body }, proxy);
    const video = input.surface === 'videos';
    const upstream = video || input.surface === 'images'
      ? await fetchMediaMutation(url, init, selected.tokenValue, video ? undefined : observedFetch)
      : await observedFetch(url, init);
    const meta = getObservedResponseMeta(upstream);
    const firstByteLatencyMs = meta?.firstByteLatencyMs ?? null;
    if (!upstream.ok) {
      const text = await readDirectError(upstream, selected.tokenValue);
      throw new SiteApiEndpointRequestError(text || 'unknown error', {
        status: upstream.status, rawErrText: text, firstByteLatencyMs,
        attemptTimedOut: meta?.timedOutBeforeFirstByte,
      });
    }
    // 媒体写入收到成功状态后，在地址池之外读取正文，避免读取中断再次提交。
    const text = input.surface === 'search' || input.surface === 'embeddings'
      ? await readRuntimeResponseText(upstream, { strict: true }) : undefined;
    const httpStatus = input.surface === 'completions' ? 200 : upstream.status;
    return { upstream, firstByteLatencyMs, baseUrl, text, httpStatus };
  });
}

type DirectResponse = Awaited<ReturnType<typeof postDirect>>;

async function settleStream(reply: FastifyReply, attempt: DirectAttempt, response: DirectResponse) {
  const { upstream, httpStatus, firstByteLatencyMs } = response;
  const stream = {
    ...await forwardCompletionsStream(upstream, reply),
    upstreamHeaders: upstream.headers, downstreamEnded: reply.raw.writableEnded,
  };
  const timing = { httpStatus, firstByteLatencyMs, latencyMs: Date.now() - attempt.requestStartedAtMs };
  if (stream.failure !== undefined) {
    await recordProxyAttemptFailure({ ...attempt, ...timing, errorText: stream.failure, stream });
    return;
  }
  await recordProxyAttemptSuccess({ ...attempt, ...timing, surface: 'completions', ...stream });
}

type DirectResult =
  | { data: unknown }
  | { httpStatus: number; errorText: string; retry: boolean; malformedResponse?: boolean };

async function settleBody(input: DirectRequest, attempt: DirectAttempt, response: DirectResponse): Promise<DirectResult> {
  const { surface } = input;
  const { upstream, baseUrl, httpStatus, firstByteLatencyMs } = response;
  const text = response.text ?? await readRuntimeResponseText(upstream, { strict: true });
  let data: unknown;
  if (surface === 'images') {
    const image = parseUpstreamImageResponse(text);
    if (!image.ok) return { httpStatus: 502, errorText: image.message, retry: false, malformedResponse: true };
    data = image.value;
  } else if (surface === 'videos') {
    const task = asRecord(parseJsonSafe(text));
    const id = asTrimmedString(task?.id);
    if (!task || !id) {
      return { httpStatus: 502, errorText: 'Upstream video response did not include id', retry: false, malformedResponse: true };
    }
    data = await mapVideoTask(input.owner, task, id, attempt, baseUrl, upstream);
  } else {
    try {
      data = JSON.parse(text);
    } catch {
      if (surface !== 'completions') {
        return { httpStatus: 502, errorText: 'Upstream returned malformed JSON', retry: false, malformedResponse: true };
      }
      data = text;
    }
  }

  const timing = { httpStatus, firstByteLatencyMs, latencyMs: Date.now() - attempt.requestStartedAtMs };
  if (surface === 'completions' || surface === 'embeddings') {
    const parsedUsage = parseProxyUsage(data);
    const failure = surface === 'completions' && detectProxyFailure({ rawText: text, usage: parsedUsage });
    if (failure) {
      return {
        httpStatus: failure.status, errorText: failure.reason,
        retry: shouldRetryProxyRequest(failure.status, failure.reason),
      };
    }
    await recordProxyAttemptSuccess({
      ...attempt, ...timing, surface, parsedUsage,
      upstreamUsagePresent: hasProxyUsagePayload(data), upstreamHeaders: upstream.headers,
    });
  } else {
    await recordProxyAttemptSuccess({ ...attempt, ...timing, surface });
  }
  return { data };
}

async function recordDispatchFailure(attempt: DirectAttempt, error: unknown) {
  const { surface, selected } = attempt;
  const endpoint = error instanceof SiteApiEndpointRequestError ? error : null;
  const status = endpoint?.status || 0;
  const detail = errorMessage(error, surface === 'search' ? 'network error' : 'network failure');
  await recordProxyAttemptFailure({
    ...attempt, httpStatus: status, errorText: detail, firstByteLatencyMs: endpoint?.firstByteLatencyMs ?? null,
    attemptTimedOut: endpoint?.attemptTimedOut ?? false,
    unconfirmed: surface === 'images' && endpoint?.addressIndependent,
  });
  if (status && isTokenExpiredError({ status, message: detail })) {
    await reportTokenExpired({
      accountId: selected.account.id, expectedIdentityRevision: selected.account.identityRevision,
      username: selected.account.username, siteName: selected.site.name, detail: `HTTP ${status}`,
    });
  }
  const retry = !endpoint?.addressIndependent && (!status || shouldRetryProxyRequest(status, detail));
  const message = surface === 'images' ? 'Upstream transport error' : `Upstream error: ${detail}`;
  return { retry, status: status || 502, detail, message: status ? detail : message };
}

function sendFailure(reply: FastifyReply, status: number, message: string) {
  return reply.code(status).send({ error: { message, type: 'upstream_error' } });
}

// 直接转发只替换上游模型，通道选择、地址池和记账由所有入口共享。
export async function handleDirectRequest(request: FastifyRequest, reply: FastifyReply, input: DirectRequest) {
  const { surface, body, requestedModel, requestStartedAtMs } = input;
  if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;
  const downstreamPolicy = getDownstreamRoutingPolicy(request);
  const forcedChannelId = getTesterForcedChannelId({ headers: request.headers, clientIp: request.ip });
  const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
  const downstreamPath = surface === 'images' ? `/v1/images/${input.action}` : `/v1/${surface}`;
  const clientContext = detectDownstreamClientContext({ downstreamPath, headers: request.headers, body });
  const isStream = surface === 'completions' && body.stream === true;
  const excludeChannelIds: number[] = [];

  for (let retryCount = 0; ; retryCount++) {
    const selected = await selectProxyChannelForAttempt({
      requestedModel, downstreamPolicy, excludeChannelIds, retryCount, forcedChannelId,
    });
    if (!selected) {
      const message = buildForcedChannelUnavailableMessage(forcedChannelId);
      await writeNoChannelProxyLog({
        warningScope: surface, modelRequested: requestedModel, downstreamPath, errorMessage: message,
        retryCount, requestStartedAtMs, isStream, clientContext, downstreamApiKeyId,
        // 视频只更新通道状态，之前的尝试没有单独的日志。
        ...(surface === 'videos' && { unloggedAttempts: retryCount }),
      });
      await reportProxyAllFailed({ model: requestedModel, reason: forcedChannelId ? message : 'No available channels after retries' });
      return reply.code(503).send({ error: { message, type: 'server_error' } });
    }
    excludeChannelIds.push(selected.channel.id);
    const attempt: DirectAttempt = {
      surface, request, selected, requestedModel, modelName: selected.actualModel || requestedModel,
      requestStartedAtMs: Date.now(), retryCount, downstreamPath, clientContext, downstreamApiKeyId, isStream,
      dispatchTrace: new ProxyDispatchTrace(),
      downstreamResponse: surface === 'completions' ? reply.raw : undefined,
    };
    let response: DirectResponse;
    try {
      response = await postDirect(input, attempt);
    } catch (error) {
      const failure = await recordDispatchFailure(attempt, error);
      if (reply.raw.headersSent) return;
      if (failure.retry && canRetryChannelSelection(retryCount, forcedChannelId)) continue;
      await reportProxyAllFailed({ model: requestedModel, reason: failure.detail });
      return sendFailure(reply, failure.status, failure.message);
    }

    let result: DirectResult;
    try {
      if (isStream) return await settleStream(reply, attempt, response);
      result = await settleBody(input, attempt, response);
    } catch (error) {
      // 已收到成功响应。读取正文、保存视频映射或结算失败都不能再提交一次。
      const image = surface === 'images';
      const detail = image ? 'Upstream transport error' : errorMessage(error, 'upstream response failed');
      await recordProxyAttemptFailure({
        ...attempt, httpStatus: 0, errorText: detail, firstByteLatencyMs: response.firstByteLatencyMs, unconfirmed: image,
      });
      if (reply.raw.headersSent) return;
      return sendFailure(reply, 502, image ? detail : 'Failed to process upstream response');
    }
    if ('data' in result) return reply.code(response.httpStatus).send(result.data);

    await recordProxyAttemptFailure({
      ...attempt, ...result, firstByteLatencyMs: response.firstByteLatencyMs, unconfirmed: surface === 'images',
    });
    if (result.retry && canRetryChannelSelection(retryCount, forcedChannelId)) continue;
    await reportProxyAllFailed({ model: requestedModel, reason: result.errorText });
    return sendFailure(reply, result.httpStatus, result.errorText);
  }
}
