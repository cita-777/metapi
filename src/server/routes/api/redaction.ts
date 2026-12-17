/**
 * Observability › Privacy masking: the records and the 7-day summary.
 *
 * A record never holds a value — only its placeholder, kind, finder and hint.
 * The masked request text is returned as the vendor got it, plus a restored view
 * built from the running masker's memory.
 */
import type { FastifyInstance } from 'fastify';
import { countRedactionRecords, listRedactionRecords, redactionSummary } from '../../services/redactionRecords.js';

export async function redactionRoutes(app: FastifyInstance): Promise<void> {
  app.get<{ Querystring: { limit?: string; offset?: string } }>('/api/redaction/records', async (request) => {
    const limit = Number.parseInt(String(request.query?.limit ?? ''), 10);
    const offset = Number.parseInt(String(request.query?.offset ?? ''), 10);
    const [records, total] = await Promise.all([
      listRedactionRecords(Number.isFinite(limit) ? limit : 50, Number.isFinite(offset) ? offset : 0),
      countRedactionRecords(),
    ]);
    return { records, total };
  });

  app.get<{ Querystring: { days?: string } }>('/api/redaction/summary', async (request) => {
    const days = Number.parseInt(String(request.query?.days ?? ''), 10);
    return await redactionSummary(Number.isFinite(days) ? days : 7);
  });
}
