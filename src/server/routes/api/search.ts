import type { FastifyInstance } from 'fastify';
import { searchManagementRecords } from '../../services/globalSearchService.js';

export async function searchRoutes(app: FastifyInstance) {
  app.post<{ Body: { query?: string; limit?: number } }>('/api/search', async (request) => {
    const { query, limit } = request.body ?? {};
    return searchManagementRecords({ query, limit });
  });
}
