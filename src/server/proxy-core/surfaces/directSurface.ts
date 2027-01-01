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
import { parseProxyUsage, readDirectUsage } from '../../services/proxyUsageParser.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import { errorMessage } from '../../shared/errors.js';
import { asRecord, asTrimmedString, isNonEmptyString, isNonNullObject, parseJsonSafe } from '../../shared/values.js';
import { normalizeStopReason } from '../../transformers/shared/normalized.js';
import { finalResponseFailure } from '../../transformers/shared/protocolLifecycle.js';
import type { UsageResponseContext } from '../proxyAccounting.js';
import {
  buildForcedChannelUnavailableMessage, canRetryChannelSelection, getTesterForcedChannelId, selectProxyChannelForAttempt,
} from '../channelSelection.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import { readRuntimeResponseText } from '../executors/types.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta } from '../firstByteTimeout.js';
import { parseUpstreamImageResponse } from '../images/imageGenerationProtocol.js';
import { buildUpstreamUrl } from '../orchestration/upstreamRequest.js';
import { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import { settleOriginalStream } from './originalResponseStream.js';
import { forwardCompletionsStream } from './completionsStream.js';
import { mapVideoTask } from './videoTasks.js';
import { fetchDirectRequest, maskDirectError, readDirectError } from './directUpstream.js';
import { getExpectedChatChoices, recordProxyAttemptFailure, recordProxyAttemptSuccess, writeNoChannelProxyLog, type DirectAttempt } from './sharedSurface.js';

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
    const upstream = await fetchDirectRequest(
      input.surface, url, init, selected.tokenValue, input.surface === 'videos' ? undefined : observedFetch,
    );
    const meta = getObservedResponseMeta(upstream);
    const firstByteLatencyMs = meta?.firstByteLatencyMs ?? null;
    if (!upstream.ok) {
      const text = await readDirectError(upstream, selected.tokenValue);
      throw new SiteApiEndpointRequestError(text || 'unknown error', {
        status: upstream.status, rawErrText: text, firstByteLatencyMs,
        attemptTimedOut: meta?.timedOutBeforeFirstByte,
      });
    }
    // 已确认成功状态。正文只在地址池外读取，断流后不能再请求一次。
    const httpStatus = input.surface === 'completions' ? 200 : upstream.status;
    return { upstream, firstByteLatencyMs, baseUrl, httpStatus };
  });
}

type DirectResponse = Awaited<ReturnType<typeof postDirect>>;

async function settleStream(reply: FastifyReply, attempt: DirectAttempt, response: DirectResponse, expectedChoices: number) {
  const { upstream, httpStatus, firstByteLatencyMs } = response;
  const result = await forwardCompletionsStream(upstream, reply, expectedChoices, attempt.selected.tokenValue);
  const usage = {
    parsedUsage: result.parsedUsage, upstreamUsagePresent: result.upstreamUsagePresent,
    upstreamHeaders: upstream.headers, downstreamEnded: reply.raw.writableEnded,
  };
  const timing = { httpStatus, firstByteLatencyMs, latencyMs: Date.now() - attempt.requestStartedAtMs };
  if (result.failure) {
    return recordProxyAttemptFailure({ ...attempt, ...timing, errorText: result.failure, usage });
  }
  return settleOriginalStream(result, () =>
    recordProxyAttemptSuccess({ ...attempt, ...timing, surface: 'completions', ...usage }));
}

type DirectResult =
  | { data: unknown }
  | { httpStatus: number; errorText: string; usage?: UsageResponseContext; malformedResponse?: boolean };

async function settleBody(input: DirectRequest, attempt: DirectAttempt, response: DirectResponse): Promise<DirectResult> {
  const { surface } = input;
  const { upstream, baseUrl, httpStatus, firstByteLatencyMs } = response;
  const text = await readRuntimeResponseText(upstream, { strict: true });
  let data: unknown;
  let failure = null;
  if (surface === 'images') {
    const image = parseUpstreamImageResponse(text);
    if (!image.ok) return { httpStatus: 502, errorText: image.message, malformedResponse: true };
    data = image.value;
  } else if (surface === 'videos') {
    const task = asRecord(parseJsonSafe(text));
    const id = asTrimmedString(task?.id);
    if (!task || !id) {
      return { httpStatus: 502, errorText: 'Upstream video response did not include id', malformedResponse: true };
    }
    data = await mapVideoTask(input.owner, task, id, attempt, baseUrl, upstream);
  } else {
    data = parseJsonSafe(text);
    if (!isNonNullObject(data)) {
      return { httpStatus: 502, errorText: 'Upstream returned malformed JSON', malformedResponse: true };
    }
    failure = finalResponseFailure(data);
    if (surface === 'completions' && Array.isArray(data.choices)
      && data.choices.some(choice => normalizeStopReason(asRecord(choice)?.finish_reason) === 'error')) {
      failure = { status: 502, reason: 'Upstream returned an error completion' };
    }
  }

  const timing = { httpStatus, firstByteLatencyMs, latencyMs: Date.now() - attempt.requestStartedAtMs };
  if (surface === 'completions' || surface === 'embeddings') {
    const reported = readDirectUsage(data);
    const usage = {
      parsedUsage: reported ?? parseProxyUsage(null), upstreamUsagePresent: reported !== null, upstreamHeaders: upstream.headers,
    };
    if (surface === 'completions') failure ??= detectProxyFailure({ rawText: text, usage: reported });
    // 内容判定失败也可能已经计费。保留已报告的用量，不再重发。
    if (failure) return { httpStatus: failure.status, errorText: maskDirectError(failure.reason, attempt.selected.tokenValue), usage };
    await recordProxyAttemptSuccess({ ...attempt, ...timing, surface, ...usage });
  } else if (failure) {
    return { httpStatus: failure.status, errorText: failure.reason };
  } else {
    await recordProxyAttemptSuccess({ ...attempt, ...timing, surface });
  }
  return { data };
}

async function recordDispatchFailure(attempt: DirectAttempt, error: unknown) {
  const { surface, selected } = attempt;
  const endpoint = error instanceof SiteApiEndpointRequestError ? error : null;
  const status = endpoint?.status || 0;
  const detail = maskDirectError(errorMessage(error, surface === 'search' ? 'network error' : 'network failure'), selected.tokenValue);
  await recordProxyAttemptFailure({
    ...attempt, httpStatus: status, errorText: detail, firstByteLatencyMs: endpoint?.firstByteLatencyMs ?? null,
    attemptTimedOut: endpoint?.attemptTimedOut ?? false,
    unconfirmed: endpoint?.addressIndependent,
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
    const { selected } = await selectProxyChannelForAttempt({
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
      if (isStream) return await settleStream(reply, attempt, response, getExpectedChatChoices(input));
      result = await settleBody(input, attempt, response);
    } catch (error) {
      // 已收到成功响应。读取正文、保存视频映射或结算失败都不能再提交一次。
      const image = surface === 'images';
      const detail = image ? 'Upstream transport error' : maskDirectError(errorMessage(error, 'upstream response failed'), selected.tokenValue);
      await recordProxyAttemptFailure({
        ...attempt, httpStatus: 0, errorText: detail, firstByteLatencyMs: response.firstByteLatencyMs, unconfirmed: true,
      });
      if (reply.raw.headersSent) return;
      return sendFailure(reply, 502, image ? detail : 'Failed to process upstream response');
    }
    if ('data' in result) return reply.code(response.httpStatus).send(result.data);

    await recordProxyAttemptFailure({
      ...attempt, ...result, firstByteLatencyMs: response.firstByteLatencyMs, unconfirmed: true,
    });
    await reportProxyAllFailed({ model: requestedModel, reason: result.errorText });
    return sendFailure(reply, result.httpStatus, result.errorText);
  }
}
