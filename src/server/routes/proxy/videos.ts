import { readRuntimeResponseText } from '../../proxy-core/executors/types.js';
import { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { fetch } from 'undici';
import { reportProxyAllFailed, reportTokenExpired } from '../../services/alertService.js';
import { isTokenExpiredError } from '../../services/alertRules.js';
import { shouldRetryProxyRequest } from '../../services/proxyRetryPolicy.js';
import { ensureModelAllowedForDownstreamKey, getDownstreamRoutingPolicy } from '../../services/downstreamPolicyService.js';
import { withSiteProxyRequestInit, withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import { getProxyUrlFromExtraConfig } from '../../services/accountExtraConfig.js';
import { cloneFormDataWithOverrides, ensureMultipartBufferParser, parseMultipartFormData } from '../../services/multipart.js';
import { buildUpstreamUrl } from '../../proxy-core/orchestration/upstreamRequest.js';
import { detectDownstreamClientContext } from '../../proxy-core/downstreamClientContext.js';
import { getProxyAuthContext, getProxyResourceOwner } from '../../middleware/auth.js';
import {
  deleteProxyVideoTaskByPublicIdForOwner,
  getProxyVideoTaskByPublicIdForOwner,
  refreshProxyVideoTaskSnapshot,
  resolveProxyVideoTaskSite,
  saveProxyVideoTask,
  type ProxyVideoTaskRecord,
} from '../../services/proxyVideoTaskStore.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { recordProxyAttemptFailure, recordProxyAttemptSuccess, writeNoChannelProxyLog } from '../../proxy-core/surfaces/sharedSurface.js';
import {
  buildForcedChannelUnavailableMessage,
  canRetryChannelSelection,
  getTesterForcedChannelId,
  selectProxyChannelForAttempt,
} from '../../proxy-core/channelSelection.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';

function rewriteVideoResponsePublicId(payload: unknown, publicId: string): unknown {
  if (!payload || typeof payload !== 'object') return payload;
  return {
    ...(payload as Record<string, unknown>),
    id: publicId,
  };
}

function sendMissingProxyAuthContext(reply: FastifyReply) {
  return reply.code(401).send({
    error: { message: 'Missing proxy auth context', type: 'authentication_error' },
  });
}

function sendVideoTaskNotFound(reply: FastifyReply) {
  return reply.code(404).send({
    error: { message: 'Video task not found', type: 'not_found_error' },
  });
}

export async function videosProxyRoute(app: FastifyInstance) {
  ensureMultipartBufferParser(app);

  app.post('/v1/videos', async (request: FastifyRequest, reply: FastifyReply) => {
    const requestStartedAtMs = Date.now();
    const owner = getProxyResourceOwner(request);
    if (!owner) return sendMissingProxyAuthContext(reply);

    const multipartForm = await parseMultipartFormData(request);
    const jsonBody = (!multipartForm && request.body && typeof request.body === 'object')
      ? request.body as Record<string, unknown>
      : null;
    const requestedModel = typeof multipartForm?.get('model') === 'string'
      ? String(multipartForm.get('model')).trim()
      : (typeof jsonBody?.model === 'string' ? jsonBody.model.trim() : '');

    if (!requestedModel) {
      return reply.code(400).send({
        error: { message: 'model is required', type: 'invalid_request_error' },
      });
    }
    if (!await ensureModelAllowedForDownstreamKey(request, reply, requestedModel)) return;

    const downstreamPolicy = getDownstreamRoutingPolicy(request);
    const forcedChannelId = getTesterForcedChannelId({
      headers: request.headers as Record<string, unknown>,
      clientIp: request.ip,
    });
    const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
    const downstreamPath = '/v1/videos';
    const clientContext = detectDownstreamClientContext({
      downstreamPath,
      headers: request.headers as Record<string, unknown>,
      body: jsonBody || Object.fromEntries(multipartForm?.entries?.() || []),
    });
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
          warningScope: 'videos',
          modelRequested: requestedModel,
          downstreamPath,
          errorMessage: noChannelMessage,
          retryCount,
          // 视频的失败尝试只更新通道状态，不写日志。
          unloggedAttempts: retryCount,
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
        surface: 'videos' as const,
        request,
        selected,
        requestedModel,
        modelName: upstreamModel,
        requestStartedAtMs: startTime, retryCount,
      };

      try {
        const { upstream, text, baseUrl } = await runWithSiteApiEndpointPool(selected.site, async (target) => {
          const targetUrl = buildUpstreamUrl(target.baseUrl, '/v1/videos');
          const accountProxy = getProxyUrlFromExtraConfig(selected.account.extraConfig);
          const requestInit = multipartForm
            ? withSiteRecordProxyRequestInit(selected.site, {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${selected.tokenValue}`,
              },
              body: cloneFormDataWithOverrides(multipartForm, {
                model: upstreamModel,
              }) as any,
            }, accountProxy)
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
            }, accountProxy);
          const response = await fetch(targetUrl, requestInit);
          const responseText = await readRuntimeResponseText(response, { strict: true });
          if (!response.ok) {
            throw new SiteApiEndpointRequestError(responseText || 'unknown error', {
              status: response.status,
              rawErrText: responseText || null,
            });
          }
          return {
            baseUrl: target.baseUrl,
            upstream: response,
            text: responseText,
          };
        });

        let data: any = {};
        try { data = JSON.parse(text); } catch { data = {}; }
        const upstreamVideoId = typeof data?.id === 'string' ? data.id.trim() : '';
        if (!upstreamVideoId) {
          return reply.code(502).send({
            error: { message: 'Upstream video response did not include id', type: 'upstream_error' },
          });
        }

        const mapping = await saveProxyVideoTask({
          ...owner,
          upstreamVideoId,
          siteUrl: baseUrl,
          tokenValue: selected.tokenValue,
          requestedModel,
          actualModel: upstreamModel,
          channelId: typeof selected.channel.id === 'number' ? selected.channel.id : null,
          accountId: typeof selected.account.id === 'number' ? selected.account.id : null,
          statusSnapshot: data,
          upstreamResponseMeta: {
            contentType: upstream.headers.get('content-type') || 'application/json',
          },
          lastUpstreamStatus: upstream.status,
        });

        const latency = Date.now() - startTime;
        await recordProxyAttemptSuccess({ ...attempt, httpStatus: upstream.status, latencyMs: latency });
        return reply.code(upstream.status).send(rewriteVideoResponsePublicId(data, mapping.publicId));
      } catch (error: any) {
        const status = error instanceof SiteApiEndpointRequestError ? (error.status || 0) : 0;
        const errorText = error?.message || 'network failure';
        await recordProxyAttemptFailure({
          ...attempt, httpStatus: status, errorText,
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
          retryCount += 1;
          continue;
        }
        await reportProxyAllFailed({
          model: requestedModel,
          reason: errorText || 'network failure',
        });
        return reply.code(status || 502).send({
          error: {
            message: status > 0 ? errorText : `Upstream error: ${errorText}`,
            type: 'upstream_error',
          },
        });
      }
    }
  });

  app.get('/v1/videos/:id', async (request: FastifyRequest<{ Params: { id: string } }>, reply: FastifyReply) => {
    const owner = getProxyResourceOwner(request);
    if (!owner) return sendMissingProxyAuthContext(reply);
    const mapping = await getProxyVideoTaskByPublicIdForOwner(request.params.id, owner);
    if (!mapping) return sendVideoTaskNotFound(reply);

    let upstream: Awaited<ReturnType<typeof fetch>>;
    try {
      ({ upstream } = await requestMappedVideoTaskUpstream(mapping, 'GET'));
    } catch (error) {
      if (isSiteApiEndpointFailure(error)) {
        return sendVideoTaskEndpointFailure(reply, error);
      }
      throw error;
    }
    const text = await readRuntimeResponseText(upstream, { strict: true });
    try {
      const data = JSON.parse(text);
      await refreshProxyVideoTaskSnapshot(mapping.publicId, owner, {
        statusSnapshot: data,
        upstreamResponseMeta: {
          contentType: upstream.headers.get('content-type') || 'application/json',
        },
        lastUpstreamStatus: upstream.status,
      });
      return reply.code(upstream.status).send(rewriteVideoResponsePublicId(data, mapping.publicId));
    } catch {
      return reply.code(upstream.status).type(upstream.headers.get('content-type') || 'application/json').send(text);
    }
  });

  app.delete('/v1/videos/:id', async (request: FastifyRequest<{ Params: { id: string } }>, reply: FastifyReply) => {
    const owner = getProxyResourceOwner(request);
    if (!owner) return sendMissingProxyAuthContext(reply);
    const mapping = await getProxyVideoTaskByPublicIdForOwner(request.params.id, owner);
    if (!mapping) return sendVideoTaskNotFound(reply);

    let upstream: Awaited<ReturnType<typeof fetch>>;
    try {
      ({ upstream } = await requestMappedVideoTaskUpstream(mapping, 'DELETE'));
    } catch (error) {
      if (isSiteApiEndpointFailure(error)) {
        return sendVideoTaskEndpointFailure(reply, error);
      }
      throw error;
    }
    if (upstream.ok) {
      await upstream.body?.cancel().catch(() => undefined);
      await deleteProxyVideoTaskByPublicIdForOwner(mapping.publicId, owner);
      return reply.code(upstream.status).send();
    }

    const text = await readRuntimeResponseText(upstream, { strict: true });
    return reply.code(upstream.status).send({
      error: { message: text || 'Upstream delete failed', type: 'upstream_error' },
    });
  });
}

async function requestMappedVideoTaskUpstream(
  mapping: ProxyVideoTaskRecord,
  method: 'GET' | 'DELETE',
): Promise<{ upstream: Awaited<ReturnType<typeof fetch>> }> {
  const buildRequest = async (baseUrl: string) => {
    const targetUrl = buildUpstreamUrl(baseUrl, `/v1/videos/${encodeURIComponent(mapping.upstreamVideoId)}`);
    const upstream = await fetch(targetUrl, await withSiteProxyRequestInit(targetUrl, {
      method,
      headers: {
        Authorization: `Bearer ${mapping.tokenValue}`,
      },
    }));
    if (!upstream.ok) {
      const errorText = await readRuntimeResponseText(upstream.clone(), { strict: true }).catch(() => '');
      if (shouldRetryProxyRequest(upstream.status, errorText || `HTTP ${upstream.status}`)) {
        await upstream.body?.cancel().catch(() => undefined);
        throw new SiteApiEndpointRequestError(errorText || `HTTP ${upstream.status}`, {
          status: upstream.status,
          rawErrText: errorText || null,
        });
      }
    }
    return { upstream };
  };

  const site = await resolveProxyVideoTaskSite(mapping.accountId);
  if (site) {
    return runWithSiteApiEndpointPool(site, (target) => buildRequest(target.baseUrl));
  }

  return buildRequest(mapping.siteUrl);
}

function isSiteApiEndpointFailure(error: unknown): error is SiteApiEndpointRequestError {
  return error instanceof SiteApiEndpointRequestError
    || (typeof error === 'object' && error !== null && (error as { name?: unknown }).name === 'SiteApiEndpointRequestError');
}

function sendVideoTaskEndpointFailure(
  reply: FastifyReply,
  error: { status?: number | null; rawErrText?: string | null; message?: string | null },
) {
  const status = typeof error.status === 'number' && error.status > 0 ? error.status : 502;
  const rawText = (typeof error.rawErrText === 'string' && error.rawErrText.trim())
    ? error.rawErrText
    : (typeof error.message === 'string' ? error.message.trim() : '');
  if (!rawText) {
    return reply.code(status).send({
      error: { message: 'Upstream request failed', type: 'upstream_error' },
    });
  }
  try {
    return reply.code(status).send(JSON.parse(rawText));
  } catch {
    return reply.code(status).type('text/plain').send(rawText);
  }
}
