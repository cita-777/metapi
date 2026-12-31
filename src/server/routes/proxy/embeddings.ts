import type { FastifyInstance } from 'fastify';
import { handleModelRequest } from '../../proxy-core/surfaces/directSurface.js';

export async function embeddingsProxyRoute(app: FastifyInstance) {
  app.post('/v1/embeddings', (request, reply) => handleModelRequest(request, reply, 'embeddings'));
}
