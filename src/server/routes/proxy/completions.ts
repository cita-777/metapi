import type { FastifyInstance } from 'fastify';
import { handleModelRequest } from '../../proxy-core/surfaces/directSurface.js';

export async function completionsProxyRoute(app: FastifyInstance) {
  app.post('/v1/completions', (request, reply) => handleModelRequest(request, reply, 'completions'));
}
