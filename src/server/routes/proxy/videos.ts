import { readRuntimeResponseText } from '../../proxy-core/executors/types.js';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { asRecord, parseJsonSafe } from '../../shared/values.js';
import { ensureMultipartBufferParser, readMediaRequest } from '../../services/multipart.js';
import { requestMappedVideoTaskUpstream } from '../../proxy-core/surfaces/videoTasks.js';
import { handleDirectRequest } from '../../proxy-core/surfaces/directSurface.js';
import { getProxyResourceOwner } from '../../middleware/auth.js';
import {
  deleteProxyVideoTaskByPublicIdForOwner,
  getProxyVideoTaskByPublicIdForOwner,
  refreshProxyVideoTaskSnapshot,
} from '../../services/proxyVideoTaskStore.js';
import { SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';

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

    const media = await readMediaRequest(request);
    if (!media.requestedModel) {
      return reply.code(400).send({ error: { message: 'model is required', type: 'invalid_request_error' } });
    }
    return handleDirectRequest(request, reply, {
      surface: 'videos', requestStartedAtMs, owner, ...media,
    });
  });

  async function handleVideoTask(request: FastifyRequest<{ Params: { id: string } }>, reply: FastifyReply) {
    const owner = getProxyResourceOwner(request);
    if (!owner) return sendMissingProxyAuthContext(reply);
    const mapping = await getProxyVideoTaskByPublicIdForOwner(request.params.id, owner);
    if (!mapping) return sendVideoTaskNotFound(reply);

    if (!mapping.tokenValue.trim()) {
      return reply.code(410).send({
        error: { message: 'Video task credentials are unavailable', type: 'gone_error' },
      });
    }

    const method = request.method === 'DELETE' ? 'DELETE' : 'GET';
    let upstream;
    try {
      ({ upstream } = await requestMappedVideoTaskUpstream(mapping, method));
    } catch (error) {
      if (error instanceof SiteApiEndpointRequestError) {
        return sendVideoTaskEndpointFailure(reply, error);
      }
      throw error;
    }
    if (method === 'DELETE') {
      if (upstream.ok) {
        await upstream.body?.cancel().catch(() => undefined);
        await deleteProxyVideoTaskByPublicIdForOwner(mapping.publicId, owner);
        return reply.code(upstream.status).send();
      }

      const text = await readRuntimeResponseText(upstream, { strict: true });
      return reply.code(upstream.status).send({
        error: { message: text || 'Upstream delete failed', type: 'upstream_error' },
      });
    }

    const text = await readRuntimeResponseText(upstream, { strict: true });
    const data = asRecord(parseJsonSafe(text));
    if (!data) {
      return reply.code(upstream.status).type(upstream.headers.get('content-type') || 'application/json').send(text);
    }
    try {
      await refreshProxyVideoTaskSnapshot(mapping.publicId, owner, {
        statusSnapshot: data,
        upstreamResponseMeta: { contentType: upstream.headers.get('content-type') || 'application/json' },
        lastUpstreamStatus: upstream.status,
      });
    } catch {
      // 快照不影响已获取的状态，响应始终使用本地任务 ID。
      console.warn('[proxy/videos] failed to update task snapshot');
    }
    return reply.code(upstream.status).send({ ...data, id: mapping.publicId });
  }

  app.get('/v1/videos/:id', handleVideoTask);
  app.delete('/v1/videos/:id', handleVideoTask);
}

function sendVideoTaskEndpointFailure(reply: FastifyReply, error: SiteApiEndpointRequestError) {
  const status = error.status || 502;
  const text = error.rawErrText || error.message;
  if (!text) return reply.code(status).send({ error: { message: 'Upstream request failed', type: 'upstream_error' } });
  const data = parseJsonSafe(text);
  return data === null ? reply.code(status).type('text/plain').send(text) : reply.code(status).send(data);
}
