import type { FastifyInstance } from 'fastify';
import { ensureMultipartBufferParser, readMediaRequest } from '../../services/multipart.js';
import { normalizeImageGenerationRequest } from '../../proxy-core/images/imageGenerationProtocol.js';
import { handleDirectRequest } from '../../proxy-core/surfaces/directSurface.js';

export async function imagesProxyRoute(app: FastifyInstance) {
  ensureMultipartBufferParser(app);

  app.post('/v1/images/generations', async (request, reply) => {
    const requestStartedAtMs = Date.now();
    const input = normalizeImageGenerationRequest(request.body);
    if (!input.ok) {
      return reply.code(400).send({ error: { message: input.message, type: 'invalid_request_error' } });
    }
    return handleDirectRequest(request, reply, {
      surface: 'images', action: 'generations', requestStartedAtMs, ...input.value,
    });
  });

  app.post('/v1/images/edits', async (request, reply) => {
    const requestStartedAtMs = Date.now();
    const { body, form, requestedModel } = await readMediaRequest(request);
    return handleDirectRequest(request, reply, {
      surface: 'images', action: 'edits', requestStartedAtMs, body, form,
      requestedModel: requestedModel || 'gpt-image-1',
    });
  });

  app.post('/v1/images/variations', async (_request, reply) => {
    return reply.code(400).send({
      error: { message: 'Image variations are not supported', type: 'invalid_request_error' },
    });
  });
}
