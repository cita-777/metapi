import { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ProxyDispatchTrace } from '../../proxy-core/proxyDispatchTrace.js';
import { config } from '../../config.js';
import { reportProxyAllFailed, reportTokenExpired } from '../../services/alertService.js';
import { isTokenExpiredError } from '../../services/alertRules.js';
import { shouldRetryProxyRequest } from '../../services/proxyRetryPolicy.js';
import { ensureModelAllowedForDownstreamKey, getDownstreamRoutingPolicy } from '../../services/downstreamPolicyService.js';
import { withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import { getProxyUrlFromExtraConfig } from '../../services/accountExtraConfig.js';
import { cloneFormDataWithOverrides, ensureMultipartBufferParser, parseMultipartFormData } from '../../services/multipart.js';
import { getProxyAuthContext } from '../../middleware/auth.js';
import { buildUpstreamUrl } from '../../proxy-core/orchestration/upstreamRequest.js';
import { detectDownstreamClientContext } from '../../proxy-core/downstreamClientContext.js';
import { fetchWithObservedFirstByte, getObservedResponseMeta } from '../../proxy-core/firstByteTimeout.js';
import { readRuntimeResponseText } from '../../proxy-core/executors/types.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { recordProxyAttemptFailure, recordProxyAttemptSuccess, writeNoChannelProxyLog } from '../../proxy-core/surfaces/sharedSurface.js';
import {
  buildForcedChannelUnavailableMessage,
  canRetryChannelSelection,
  getTesterForcedChannelId,
  selectProxyChannelForAttempt,
} from '../../proxy-core/channelSelection.js';
import {
  normalizeImageGenerationRequest,
  parseUpstreamImageResponse,
} from '../../proxy-core/images/imageGenerationProtocol.js';

export async function imagesProxyRoute(app: FastifyInstance) {
  ensureMultipartBufferParser(app);

  app.post('/v1/images/generations', async (request: FastifyRequest, reply: FastifyReply) => {
    const requestStartedAtMs = Date.now();
    const input = normalizeImageGenerationRequest(request.body);
    if (!input.ok) {
      return reply.code(400).send({
        error: { message: input.message, type: 'invalid_request_error' },
      });
    }

    const { body, requestedModel } = input.value;
    if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;
    const downstreamPolicy = getDownstreamRoutingPolicy(request);
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    const downstreamPath = '/v1/images/generations';
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body,
    });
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
          warningScope: 'images',
          modelRequested: requestedModel,
          downstreamPath,
          errorMessage: noChannelMessage,
          retryCount,
          requestStartedAtMs,
          isStream: false,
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
        surface: 'images' as const,
        request,
        selected,
        requestedModel,
        modelName: upstreamModel,
        requestStartedAtMs: startTime, retryCount,
        downstreamPath, clientContext, downstreamApiKeyId, isStream: false,
      };

      try {
        const { upstream, text, firstByteLatencyMs } = await runWithSiteApiEndpointPool(selected.site, async (target) => {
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
          const responseText = await readRuntimeResponseText(response, { strict: true });
          if (!response.ok) {
            throw new SiteApiEndpointRequestError(responseText || 'unknown error', {
              status: response.status,
              rawErrText: responseText || null,
              firstByteLatencyMs: observedFirstByteLatencyMs,
              attemptTimedOut: getObservedResponseMeta(response)?.timedOutBeforeFirstByte === true,
            });
          }
          return {
            upstream: response,
            text: responseText,
            firstByteLatencyMs: observedFirstByteLatencyMs,
          };
        });

        const data = parseUpstreamImageResponse(text);
        if (!data.ok) {
          await recordProxyAttemptFailure({
            ...attempt, httpStatus: 502, errorText: data.message, firstByteLatencyMs, malformedResponse: true,
          });
          if (canRetryChannelSelection(retryCount, forcedChannelId)) {
            retryCount++;
            continue;
          }
          await reportProxyAllFailed({
            model: requestedModel,
            reason: data.message,
          });
          return reply.code(502).send({
            error: { message: data.message, type: 'upstream_error' },
          });
        }

        const latency = Date.now() - startTime;
        await recordProxyAttemptSuccess({ ...attempt, httpStatus: upstream.status, latencyMs: latency, firstByteLatencyMs });
        return reply.code(upstream.status).send(data.value);
      } catch (err: any) {
        const status = err instanceof SiteApiEndpointRequestError ? (err.status || 0) : 0;
        const errorText = err?.message || 'network failure';
        const firstByteLatencyMs = err instanceof SiteApiEndpointRequestError ? err.firstByteLatencyMs : null;
        await recordProxyAttemptFailure({
          ...attempt, httpStatus: status, errorText, firstByteLatencyMs,
          attemptTimedOut: err instanceof SiteApiEndpointRequestError && err.attemptTimedOut,
        });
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
          error: {
            message: status > 0 ? errorText : 'Upstream transport error',
            type: 'upstream_error',
          },
        });
      }
    }
  });

  app.post('/v1/images/edits', async (request: FastifyRequest, reply: FastifyReply) => {
    const requestStartedAtMs = Date.now();
    const multipartForm = await parseMultipartFormData(request);
    const jsonBody = (!multipartForm && request.body && typeof request.body === 'object')
      ? request.body as Record<string, unknown>
      : null;
    const requestedModel = typeof multipartForm?.get('model') === 'string'
      ? String(multipartForm.get('model')).trim()
      : (typeof jsonBody?.model === 'string' ? jsonBody.model.trim() : '') || 'gpt-image-1';

    if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;
    const downstreamPolicy = getDownstreamRoutingPolicy(request);
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    const downstreamPath = '/v1/images/edits';
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body: jsonBody || Object.fromEntries(multipartForm?.entries?.() || []),
    });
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
          warningScope: 'images',
          modelRequested: requestedModel,
          downstreamPath,
          errorMessage: noChannelMessage,
          retryCount,
          requestStartedAtMs,
          isStream: false,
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
      const startTime = Date.now();
      const attempt = {
        dispatchTrace: new ProxyDispatchTrace(),
        surface: 'images' as const,
        request,
        selected,
        requestedModel,
        modelName: upstreamModel,
        requestStartedAtMs: startTime, retryCount,
        downstreamPath, clientContext, downstreamApiKeyId, isStream: false,
      };

      try {
        const { upstream, text, firstByteLatencyMs } = await runWithSiteApiEndpointPool(selected.site, async (target) => {
          const attemptStartedAtMs = Date.now();
          const targetUrl = buildUpstreamUrl(target.baseUrl, downstreamPath);
          const requestInit = multipartForm
            ? withSiteRecordProxyRequestInit(selected.site, {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${selected.tokenValue}`,
              },
              body: cloneFormDataWithOverrides(multipartForm, {
                model: upstreamModel,
              }) as any,
            }, getProxyUrlFromExtraConfig(selected.account.extraConfig))
            : withSiteRecordProxyRequestInit(selected.site, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${selected.tokenValue}`,
              },
              body: JSON.stringify({
                ...(jsonBody || {}),
                model: upstreamModel,
              }),
            }, getProxyUrlFromExtraConfig(selected.account.extraConfig));
          const response = await fetchWithObservedFirstByte(
            async (signal) => attempt.dispatchTrace.fetch(downstreamPath, targetUrl, {
              ...requestInit,
              signal,
            }),
            {
              firstByteTimeoutMs,
              startedAtMs: attemptStartedAtMs,
            },
          );
          const observedFirstByteLatencyMs = getObservedResponseMeta(response)?.firstByteLatencyMs ?? null;
          const responseText = await readRuntimeResponseText(response, { strict: true });
          if (!response.ok) {
            throw new SiteApiEndpointRequestError(responseText || 'unknown error', {
              status: response.status,
              rawErrText: responseText || null,
              firstByteLatencyMs: observedFirstByteLatencyMs,
              attemptTimedOut: getObservedResponseMeta(response)?.timedOutBeforeFirstByte === true,
            });
          }
          return {
            upstream: response,
            text: responseText,
            firstByteLatencyMs: observedFirstByteLatencyMs,
          };
        });

        const data = parseUpstreamImageResponse(text);
        if (!data.ok) {
          await recordProxyAttemptFailure({
            ...attempt, httpStatus: 502, errorText: data.message, firstByteLatencyMs, malformedResponse: true,
          });
          if (canRetryChannelSelection(retryCount, forcedChannelId)) {
            retryCount++;
            continue;
          }
          await reportProxyAllFailed({
            model: requestedModel,
            reason: data.message,
          });
          return reply.code(502).send({
            error: { message: data.message, type: 'upstream_error' },
          });
        }

        const latency = Date.now() - startTime;
        await recordProxyAttemptSuccess({ ...attempt, httpStatus: upstream.status, latencyMs: latency, firstByteLatencyMs });
        return reply.code(upstream.status).send(data.value);
      } catch (err: any) {
        const status = err instanceof SiteApiEndpointRequestError ? (err.status || 0) : 0;
        const errorText = err?.message || 'network failure';
        const firstByteLatencyMs = err instanceof SiteApiEndpointRequestError ? err.firstByteLatencyMs : null;
        await recordProxyAttemptFailure({
          ...attempt, httpStatus: status, errorText, firstByteLatencyMs,
          attemptTimedOut: err instanceof SiteApiEndpointRequestError && err.attemptTimedOut,
        });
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
          error: {
            message: status > 0 ? errorText : 'Upstream transport error',
            type: 'upstream_error',
          },
        });
      }
    }
  });

  app.post('/v1/images/variations', async (_request: FastifyRequest, reply: FastifyReply) => {
    return reply.code(400).send({
      error: {
        message: 'Image variations are not supported',
        type: 'invalid_request_error',
      },
    });
  });
}
