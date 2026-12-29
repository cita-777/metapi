import type { FastifyInstance } from 'fastify';
import { searchManagementRecords } from '../../services/globalSearchService.js';

export async function searchRoutes(app: FastifyInstance) {
  app.post<{ Body: { query?: string; limit?: number } }>('/api/search', async (request, reply) => {
    const { query, limit } = request.body ?? {};
    const controller = new AbortController();
    const cancel = () => controller.abort();
    reply.raw.once('close', cancel);
    try {
      return await searchManagementRecords({ query, limit }, controller.signal);
    } finally {
      reply.raw.off('close', cancel);
    }
  });
}
