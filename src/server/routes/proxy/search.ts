import type { FastifyInstance } from 'fastify';
import { asRecordOrEmpty, asTrimmedString } from '../../shared/values.js';
import { handleDirectRequest } from '../../proxy-core/surfaces/directSurface.js';

const DEFAULT_SEARCH_MODEL = '__search';
const DEFAULT_MAX_RESULTS = 10;
const MAX_MAX_RESULTS = 20;

export async function searchProxyRoute(app: FastifyInstance) {
  app.post('/v1/search', async (request, reply) => {
    const requestStartedAtMs = Date.now();
    const body = asRecordOrEmpty(request.body);
    const query = asTrimmedString(body.query);
    if (!query) {
      return reply.code(400).send({
        error: { message: 'query is required', type: 'invalid_request_error' },
      });
    }
    if (body.stream === true) {
      return reply.code(400).send({
        error: { message: 'search does not support streaming', type: 'invalid_request_error' },
      });
    }
    const maxResults = body.max_results ?? DEFAULT_MAX_RESULTS;
    if (typeof maxResults !== 'number' || !Number.isInteger(maxResults) || maxResults < 1 || maxResults > MAX_MAX_RESULTS) {
      return reply.code(400).send({
        error: {
          message: `max_results must be an integer between 1 and ${MAX_MAX_RESULTS}`,
          type: 'invalid_request_error',
        },
      });
    }

    return handleDirectRequest(request, reply, {
      surface: 'search', requestStartedAtMs, body, maxResults,
      requestedModel: asTrimmedString(body.model) || DEFAULT_SEARCH_MODEL,
    });
  });
}
