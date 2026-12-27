import { readRuntimeResponseText } from '../../proxy-core/executors/types.js';
import { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ProxyDispatchTrace } from '../../proxy-core/proxyDispatchTrace.js';
import { config } from '../../config.js';
import { reportProxyAllFailed, reportTokenExpired } from '../../services/alertService.js';
import { isTokenExpiredError } from '../../services/alertRules.js';
import { shouldRetryProxyRequest } from '../../services/proxyRetryPolicy.js';
import { hasProxyUsagePayload, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { ensureModelAllowedForDownstreamKey, getDownstreamRoutingPolicy } from '../../services/downstreamPolicyService.js';
import { withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import { getProxyUrlFromExtraConfig } from '../../services/accountExtraConfig.js';
import { detectProxyFailure } from '../../services/proxyFailureJudge.js';
import { getProxyAuthContext } from '../../middleware/auth.js';
import { buildUpstreamUrl } from '../../proxy-core/orchestration/upstreamRequest.js';
import { detectDownstreamClientContext } from '../../proxy-core/downstreamClientContext.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta } from '../../proxy-core/firstByteTimeout.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { forwardCompletionsStream } from '../../proxy-core/surfaces/completionsStream.js';
import { recordProxyAttemptFailure, recordProxyAttemptSuccess, writeNoChannelProxyLog } from '../../proxy-core/surfaces/sharedSurface.js';
import {
  buildForcedChannelUnavailableMessage,
  canRetryChannelSelection,
  getTesterForcedChannelId,
  selectProxyChannelForAttempt,
} from '../../proxy-core/channelSelection.js';

export async function completionsProxyRoute(app: FastifyInstance) {
  app.post('/v1/completions', async (request: FastifyRequest, reply: FastifyReply) => {
    const requestStartedAtMs = Date.now();
    const body = request.body as any;
    const requestedModel = body?.model;
    if (!requestedModel) {
      return reply.code(400).send({ error: { message: 'model is required', type: 'invalid_request_error' } });
    }
    if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;
    const downstreamPolicy = getDownstreamRoutingPolicy(request);
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    const downstreamPath = '/v1/completions';
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body,
    });

    const isStream = body.stream === true;
    const firstByteTimeoutMs = Math.max(0, Math.trunc((config.proxyFirstByteTimeoutSec || 0) * 1000));
    const excludeChannelIds: number[] = [];
    let retryCount = 0;

    while (retryCount <= getProxyMaxChannelRetries()) {
      const selected = await selectProxyChannelForAttempt({
        requestedModel,
        downstreamPolicy,
        excludeChannelIds,
        retryCount,
        forcedChannelId,
      });

      if (!selected) {
        const noChannelMessage = buildForcedChannelUnavailableMessage(forcedChannelId);
        await writeNoChannelProxyLog({
          warningScope: 'completions',
          modelRequested: requestedModel,
          downstreamPath,
          errorMessage: noChannelMessage,
          retryCount,
          requestStartedAtMs,
          isStream,
          clientContext,
          downstreamApiKeyId,
        });
        await reportProxyAllFailed({
          model: requestedModel,
          reason: forcedChannelId ? noChannelMessage : 'No available channels after retries',
        });
        return reply.code(503).send({
          error: { message: noChannelMessage, type: 'server_error' },
        });
      }

      excludeChannelIds.push(selected.channel.id);

      const upstreamModel = selected.actualModel || requestedModel;
      const forwardBody = { ...body, model: upstreamModel };
      const startTime = Date.now();
      const attempt = {
        dispatchTrace: new ProxyDispatchTrace(),
        surface: 'completions' as const,
        downstreamResponse: reply.raw,
        request,
        selected,
        requestedModel,
        modelName: upstreamModel,
        requestStartedAtMs: startTime, retryCount,
        downstreamPath, clientContext, downstreamApiKeyId, isStream,
      };
      try {
        const { upstream, firstByteLatencyMs } = await runWithSiteApiEndpointPool(selected.site, async (target) => {
          const attemptStartedAtMs = Date.now();
          const targetUrl = buildUpstreamUrl(target.baseUrl, downstreamPath);
          const response = await fetchWithObservedFirstByte(
            async (signal) => attempt.dispatchTrace.fetch(downstreamPath, targetUrl, withSiteRecordProxyRequestInit(selected.site, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${selected.tokenValue}`,
              },
              body: JSON.stringify(forwardBody),
              signal,
            }, getProxyUrlFromExtraConfig(selected.account.extraConfig))),
            {
              firstByteTimeoutMs,
              startedAtMs: attemptStartedAtMs,
            },
          );
          const observedFirstByteLatencyMs = getObservedResponseMeta(response)?.firstByteLatencyMs ?? null;
          if (!response.ok) {
            const errText = await readRuntimeResponseText(response, { strict: true }).catch(() => 'unknown error');
            throw new SiteApiEndpointRequestError(errText || 'unknown error', {
              status: response.status,
              rawErrText: errText || null,
              firstByteLatencyMs: observedFirstByteLatencyMs,
              attemptTimedOut: getObservedResponseMeta(response)?.timedOutBeforeFirstByte === true,
            });
          }
          return {
            upstream: response,
            firstByteLatencyMs: observedFirstByteLatencyMs,
          };
        });

        if (isStream) {
          const stream = {
            ...await forwardCompletionsStream(upstream, reply),
            upstreamHeaders: upstream.headers, downstreamEnded: reply.raw.writableEnded,
          };
          const latencyMs = Date.now() - startTime;
          if (stream.failure !== undefined) {
            await recordProxyAttemptFailure({
              ...attempt, httpStatus: 200, errorText: stream.failure, latencyMs, firstByteLatencyMs, stream,
            });
          } else {
            await recordProxyAttemptSuccess({
              ...attempt, ...stream, httpStatus: 200, latencyMs, firstByteLatencyMs,
            });
          }
          return;
        }

        const rawText = await readRuntimeResponseText(upstream, { strict: true });
        let data: any = rawText;
        try {
          data = JSON.parse(rawText);
        } catch {
          data = rawText;
        }
        const latency = Date.now() - startTime;
        const parsedUsage = parseProxyUsage(data);
        const failure = detectProxyFailure({ rawText, usage: parsedUsage });
        if (failure) {
          const errText = failure.reason;
          await recordProxyAttemptFailure({
            ...attempt, httpStatus: failure.status, errorText: errText, firstByteLatencyMs, latencyMs: latency,
          });

          if (shouldRetryProxyRequest(failure.status, errText) && canRetryChannelSelection(retryCount, forcedChannelId)) {
            retryCount += 1;
            continue;
          }

          await reportProxyAllFailed({
            model: requestedModel,
            reason: failure.reason,
          });

          return reply.code(failure.status).send({
            error: { message: errText, type: 'upstream_error' },
          });
        }

        await recordProxyAttemptSuccess({
          ...attempt, parsedUsage, upstreamUsagePresent: hasProxyUsagePayload(data), upstreamHeaders: upstream.headers,
          httpStatus: 200, latencyMs: latency, firstByteLatencyMs,
        });
        return reply.send(data);
      } catch (err: any) {
        const status = err instanceof SiteApiEndpointRequestError ? (err.status || 0) : 0;
        const errorText = err?.message || 'network failure';
        const firstByteLatencyMs = err instanceof SiteApiEndpointRequestError ? err.firstByteLatencyMs : null;
        await recordProxyAttemptFailure({
          ...attempt, httpStatus: status, errorText, firstByteLatencyMs,
          attemptTimedOut: err instanceof SiteApiEndpointRequestError && err.attemptTimedOut,
        });
        if (reply.raw.headersSent) return;
        if (status > 0 && isTokenExpiredError({ status, message: errorText })) {
          await reportTokenExpired({
            accountId: selected.account.id,
            expectedIdentityRevision: selected.account.identityRevision,
            username: selected.account.username,
            siteName: selected.site.name,
            detail: `HTTP ${status}`,
          });
        }
        if ((status > 0 ? shouldRetryProxyRequest(status, errorText) : true) && canRetryChannelSelection(retryCount, forcedChannelId)) {
          retryCount++;
          continue;
        }
        await reportProxyAllFailed({
          model: requestedModel,
          reason: errorText || 'network failure',
        });
        return reply.code(status || 502).send({
          error: { message: status > 0 ? errorText : `Upstream error: ${errorText}`, type: 'upstream_error' },
        });
      }
    }
  });
}
